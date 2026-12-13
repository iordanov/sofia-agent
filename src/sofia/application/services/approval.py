from datetime import timedelta
from sofia.domain import Approval, ApprovalId, Decision, TaskState, ActionKind, Digest
from sofia.domain.errors import ApprovalInvalid, AccessDenied, InvalidTransition
from sofia.domain.values import uint
from .common import Core

class ApprovalService(Core):
    def __init__(self, uow, clock, ids, max_ttl_seconds=900, *, security=None):
        super().__init__(uow, clock, security=security)
        uint(max_ttl_seconds, 'approval TTL', 1)
        self.ids, self.max_ttl_seconds = ids, max_ttl_seconds

    def grant(self, scope, task_id, action_id, ttl_seconds=300):
        with self.uow.project_guard(scope.project), self.uow.transaction():
            task, project, policy = self.load(scope, task_id)
            action = self.action(task, action_id)
            if task.state not in (TaskState.READY, TaskState.RUNNING, TaskState.WAITING_APPROVAL, TaskState.PAUSED) or action.id in {r.action_id for r in task.results} or (task.intent and task.intent.action_id == action.id):
                raise InvalidTransition('Action cannot be approved')
            return self._grant(scope, task, project, policy, action, ttl_seconds)

    def grant_model(self, scope, task_id, action, ttl_seconds=300):
        # Explicit human approval of a digest-bound, separate planning request.
        with self.uow.project_guard(scope.project), self.uow.transaction():
            task, project, policy = self.load(scope, task_id)
            if task.state is not TaskState.PLANNING or action.kind is not ActionKind.MODEL_CONTEXT or action.task_id != task.id or action.depends_on:
                raise InvalidTransition('Not a planning request')
            return self._grant(scope, task, project, policy, action, ttl_seconds)

    def _grant(self, scope, task, project, policy, action, ttl):
        self.security.require_approver(scope)
        uint(ttl, 'approval TTL', 1)
        if ttl > self.max_ttl_seconds or self.decision(policy, scope, project, action) is not Decision.REVIEW:
            raise ApprovalInvalid('Approval not eligible')
        now = self.clock.now()
        approval = Approval(ApprovalId(self.ids.new()), scope.actor, project.id, action.id,
                            action.digest, policy.version, now, now + timedelta(seconds=ttl))
        self.uow.approvals.add(approval)
        self.audit(scope, task, 'approved', action.id, action.digest)
        return approval

    def revoke(self, scope, task_id, approval_id, *, model_request=None):
        with self.uow.project_guard(scope.project), self.uow.transaction():
            task, _, _ = self.load(scope, task_id)
            self.security.require_approver(scope)
            approval = self.uow.approvals.get(approval_id)
            action = self.action(task, approval.action_id) if model_request is None else model_request
            if model_request is not None and (action.kind is not ActionKind.MODEL_CONTEXT or action.task_id != task.id or action.id != approval.action_id or action.project_id != scope.project):
                raise AccessDenied('Approval scope mismatch')
            if approval.actor_id != scope.actor or approval.project_id != scope.project or approval.action_digest != action.digest:
                raise AccessDenied('Approval scope mismatch')
            revoked = approval.revoke()
            self.uow.approvals.replace(approval, revoked)
            self.audit(scope, task, 'revoked', approval.action_id)
            return revoked

    def consume(self, scope, project, action, approval_id):
        self.security.require_approver(scope)
        if approval_id is None:
            raise ApprovalInvalid('Approval required')
        approval = self.uow.approvals.get(approval_id)
        consumed = approval.consume(scope.actor, project, action, self.clock.now())
        self.uow.approvals.replace(approval, consumed)
        return consumed
