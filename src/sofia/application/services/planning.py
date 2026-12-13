"""Explicitly approved, budgeted model proposal. Never dispatches a proposed plan."""
from sofia.domain import Action, ActionKind, ProfilePayload, TaskState, Decision, Digest
from sofia.domain.errors import InvalidTransition, ApprovalInvalid, BudgetExceeded, InvalidPlan
from sofia.domain.values import uint
from ..dto import AuthorizedAction, ModelReply
from ..errors import ModelError, NotFound, RejectedModelReply
from .common import Core
from .tasks import check_plan_size

class PlanningService(Core):
    def __init__(self, uow, clock, approvals, provider, limits, max_context_bytes=65536, *, security=None):
        super().__init__(uow, clock, security=security)
        uint(max_context_bytes, 'context limit', 1)
        self.approvals, self.provider, self.limits, self.max_context_bytes = approvals, provider, limits, max_context_bytes

    def propose(self, scope, task_id, request: Action, context: bytes, reservation: int, approval_id):
        if (type(request) is not Action or request.kind is not ActionKind.MODEL_CONTEXT or
                type(context) is not bytes or len(context) > self.max_context_bytes or
                request.payload.definition_digest != Digest.of(context)):
            raise ApprovalInvalid('Context does not match approved request')
        self.security.check_context(context, self.max_context_bytes)
        uint(reservation, 'reservation', 1)
        with self.uow.project_guard(scope.project):
            with self.uow.transaction():
                task, project, policy = self.load(scope, task_id)
                if task.state is not TaskState.PLANNING or request.task_id != task.id or request.depends_on:
                    raise InvalidTransition('Not a planning request')
                self.security.check_limits(project, self.limits)
                if self.decision(policy, scope, project, request) is not Decision.REVIEW:
                    raise ApprovalInvalid('Model egress requires review')
                before = self.uow.budgets.get(task.id)
                if before.reserved or before.uncertain:
                    raise BudgetExceeded('Unresolved prior model usage')
                after = before.reserve(reservation)
                try:
                    consumed = self.approvals.consume(scope, project, request, approval_id)
                except NotFound:
                    raise ApprovalInvalid('Approval unavailable') from None
                self.uow.model_requests.claim(request.id, task.id, reservation)
                self.uow.budgets.save(task.id, before, after)
                proof = Digest.canonical({'request': request.digest.value, 'approval': str(consumed.id),
                                          'policy': policy.version.value, 'actor': str(scope.actor), 'reservation': reservation})
                self.audit(scope, task, 'model_authorized', request.id, proof)
                self.audit(scope, task, 'model_reserved', request.id)
                spec = AuthorizedAction(scope, request, policy.version, proof, self.limits, consumed.id)
            try:
                reply = self.provider.propose(spec, context, reservation)
                if type(reply) is not ModelReply:
                    raise ModelError('Malformed model reply')
            except RejectedModelReply as rejected:
                with self.uow.transaction():
                    self.uow.budgets.save(task.id, after, after.settle(reservation, rejected.usage))
                    self.audit(scope, task, 'model_settled', request.id)
                    self.audit(scope, task, 'model_rejected', request.id)
                raise ModelError('Model proposal rejected; known usage recorded') from None
            except Exception:
                with self.uow.transaction():
                    self.uow.budgets.save(task.id, after, after.mark_unknown())
                    self.audit(scope, task, 'model_unknown', request.id)
                raise ModelError('Model outcome unknown; further calls blocked') from None
            with self.uow.transaction():
                self.uow.budgets.save(task.id, after, after.settle(reservation, reply.usage))
                self.audit(scope, task, 'model_settled', request.id)
            # Even invalid proposals are billed; never automatically accepted.
            if reply.plan.task_id != task.id or reply.plan.project_id != scope.project or reply.plan.revision != (task.plan.revision + 1 if task.plan else 1):
                raise InvalidPlan('Proposal scope or revision mismatch')
            if reply.usage > reservation:
                raise BudgetExceeded('Provider exceeded reservation; usage recorded')
            check_plan_size(reply.plan)
            # Recheck current policy after the model call; billing is already settled.
            if self.security.engine is not None:
                with self.uow.transaction():
                    _, current_project, current_policy = self.load(scope, task_id)
                    self.security.check_plan(current_policy, scope, current_project, reply.plan)
            return reply.plan
