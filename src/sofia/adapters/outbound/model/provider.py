"""ModelProvider boundary. No proposal is accepted or executed here."""
from sofia.application.dto import AuthorizedAction, ModelReply, AuditEvent
from sofia.application.errors import ModelError, RejectedModelReply
from sofia.application.services.security import SecurityService
from sofia.domain import ActionKind, Digest, Decision, TaskState
from .contracts import ModelProfile, BackendReply, parse_plan, require


class ControlledModelProvider:
    def __init__(self, uow, clock, ids, security, profiles, backend):
        require(type(security) is SecurityService and security.engine is not None and security.uow is uow)
        require(type(profiles) is tuple and bool(profiles) and all(type(p) is ModelProfile for p in profiles))
        require(len({(p.project,p.version,p.request_profile) for p in profiles}) == len(profiles))
        self._uow,self._clock,self._ids,self._security,self._profiles,self._backend = uow,clock,ids,security,profiles,backend

    def _authorize(self, spec, context, reservation):
        require(type(spec) is AuthorizedAction and spec.action.kind is ActionKind.MODEL_CONTEXT and not spec.action.depends_on)
        require(type(reservation) is int and reservation > 0 and type(context) is bytes)
        require(spec.action.payload.definition_digest == Digest.of(context))
        self._security.check_context(context)
        with self._uow.transaction():
            project,policy = self._security.access(spec.scope)
            task = self._uow.tasks.get(spec.action.task_id)
            approval = self._uow.approvals.get(spec.approval_id)
            budget = self._uow.budgets.get(task.id)
            self._security.check_limits(project,spec.limits)
            self._security.require_approver(spec.scope)
            require(task.state is TaskState.PLANNING and task.project_id == project.id and policy.version == spec.policy_version)
            require(self._security.evaluate(policy,spec.scope,project,spec.action) is Decision.REVIEW)
            require(approval.id == spec.approval_id and approval.action_id == spec.action.id and approval.action_digest == spec.action.digest)
            require(approval.actor_id == spec.scope.actor and approval.project_id == project.id and approval.policy_version == policy.version)
            require(not approval.revoked and approval.consumed_at is not None and approval.consumed_at <= self._clock.now() < approval.expires_at)
            require(budget.reserved == reservation and not budget.uncertain and self._uow.model_requests.get(spec.action.id) is True)
            proof = Digest.canonical({'request':spec.action.digest.value,'approval':str(approval.id),'policy':policy.version.value,'actor':str(spec.scope.actor),'reservation':reservation})
            require(proof == spec.evidence)
            profile = next(p for p in self._profiles if (p.project,p.version,p.request_profile) == (project.id,policy.version,spec.action.payload.profile))
            require(reservation >= profile.pricing.reservation and spec.limits.timeout_seconds <= 120)
            # Catalog itself is egress: deny any template not currently authorized, not just selected ones.
            from sofia.domain import Action, ActionId
            from uuid import UUID
            self._security.check_context(profile.model.encode('ascii'))
            for index, template in enumerate(profile.templates):
                target = template.payload.path.value if hasattr(template.payload, 'path') else template.payload.profile
                self._security.check_context(target.encode('ascii'))
                action = Action(ActionId(UUID(int=index+1)),task.id,project.id,template.kind,template.payload)
                require(self._security.evaluate(policy,spec.scope,project,action) in (Decision.ALLOW,Decision.REVIEW))
            if hasattr(self._uow.model_requests, "assert_binding"):
                self._uow.model_requests.assert_binding(spec.action.id, task.id, reservation)
            self._uow.model_requests.claim_dispatch(spec.action.id)
            self._uow.audit.append(AuditEvent(spec.scope, task.id, task.revision, 'model_dispatched',
                                             self._clock.now(), spec.action.id, proof))
            return task,profile

    def propose(self, spec, context, reservation):
        try:
            task,profile = self._authorize(spec,context,reservation)
        except Exception:
            raise ModelError('Model authorization denied') from None
        # No retry even on a timeout; request may have been billed.
        try:
            reply = self._backend.propose(profile,context,spec.limits.timeout_seconds)
            require(type(reply) is BackendReply)
            usage = profile.pricing.cost(reply.input_tokens,reply.output_tokens)
        except Exception:
            raise ModelError('Model outcome unknown') from None
        if (reply.proposal is None or reply.input_tokens > profile.pricing.max_input_tokens or
                reply.output_tokens > profile.pricing.max_output_tokens or usage > reservation):
            raise RejectedModelReply(usage)
        try:
            plan = parse_plan(reply.proposal,profile,task,self._ids)
        except ModelError:
            raise RejectedModelReply(usage) from None
        return ModelReply(plan,usage)
