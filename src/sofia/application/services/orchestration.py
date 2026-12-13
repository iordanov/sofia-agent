"""One action per call; policy and durable intent precede any execution."""
from sofia.domain import (TaskState, Event, ActionKind, Decision, ExecutionIntent,
                          ExecutionResult, Outcome, Digest, ResourceLimits)
from sofia.domain.errors import AccessDenied, ApprovalInvalid, InvalidTransition
from ..dto import AuthorizedAction
from ..errors import NotFound, ExecutionError
from .common import Core

class AgentOrchestrator(Core):
    def __init__(self, uow, clock, approvals, runner, validator, limits: ResourceLimits, *, security=None, dispatch_check=None):
        super().__init__(uow, clock, security=security)
        self.approvals, self.runner, self.validator, self.limits = approvals, runner, validator, limits
        self.dispatch_check = dispatch_check

    def step(self, scope, task_id, approval_id=None, *, expected_kind=None):
        with self.uow.project_guard(scope.project):
            with self.uow.transaction():
                task, project, policy = self.load(scope, task_id)
                if task.state is TaskState.WAITING_APPROVAL:
                    # No persistence until the exact pending action is approved.
                    running = task.transition(Event.APPROVED, expected_revision=task.revision,
                                              evidence=Digest.canonical({'review': str(task.id)}))
                elif task.state is TaskState.RUNNING:
                    running = task
                else:
                    raise InvalidTransition('Task is not dispatchable')
                if running.intent or running.has_unknown:
                    raise InvalidTransition('Recovery required before dispatch')
                if self.uow.tasks.unresolved(scope.project, task.id):
                    raise InvalidTransition('Other project execution requires recovery')
                ready = running.ready_actions()
                if not ready:
                    raise InvalidTransition('No ready action; validate instead')
                action = ready[0]
                if expected_kind is not None and action.kind is not expected_kind:
                    raise InvalidTransition('Unexpected next action kind')
                self.security.check_limits(project, self.limits)
                decision = self.security.evaluate(policy, scope, project, action)
                if action.kind is ActionKind.MODEL_CONTEXT or decision not in (Decision.ALLOW, Decision.REVIEW):
                    # Model egress uses its separate budget/approval path only.
                    self.audit(scope, task, 'denied', action.id, action.digest)
                    return self.move(scope, task, Event.PAUSE, 'paused')
                if self.dispatch_check is not None:
                    self.dispatch_check(scope, action, policy.version)
                if decision is Decision.REVIEW and approval_id is None:
                    return task if task.state is TaskState.WAITING_APPROVAL else self.move(scope, task, Event.REVIEW, 'review')
                consumed = None
                if decision is Decision.REVIEW:
                    try:
                        consumed = self.approvals.consume(scope, project, action, approval_id)
                    except NotFound:
                        raise ApprovalInvalid('Approval unavailable') from None
                elif approval_id is not None:
                    raise ApprovalInvalid('Unexpected approval')
                proof = Digest.canonical({'actor': str(scope.actor), 'project': str(scope.project),
                    'action': action.digest.value, 'policy': policy.version.value,
                    'approval': str(consumed.id) if consumed else None,
                    'limits': [self.limits.timeout_seconds, self.limits.memory_mib, self.limits.cpu_percent,
                               self.limits.output_bytes, self.limits.max_processes, self.limits.disk_bytes]})
                if task.state is TaskState.WAITING_APPROVAL:
                    task = self.move(scope, task, Event.APPROVED, 'approved', evidence=proof)
                intent = ExecutionIntent(action.id, action.digest, proof)
                self.uow.intents.add(task.id, intent)
                task = self.save(scope, task, task.record_intent(intent, expected_revision=task.revision), 'intent', action.id, proof)
                spec = AuthorizedAction(scope, action, policy.version, proof, self.limits, consumed.id if consumed else None)
            # Transaction committed. External I/O never runs inside the transaction.
            try:
                result = self.runner.start(spec)
                if (type(result) is not ExecutionResult or result.action_id != action.id or
                        (result.outcome is not Outcome.UNKNOWN and result.evidence is None)):
                    raise ExecutionError('Invalid adapter result')
            except Exception:
                result = ExecutionResult(action.id, Outcome.UNKNOWN)
            with self.uow.transaction():
                current, _, _ = self.load(scope, task_id)
                if current.revision != task.revision or current.intent != intent:
                    raise InvalidTransition('Dispatch state changed; recovery required')
                current = self.save(scope, current, current.record_result(result, expected_revision=current.revision), 'result', action.id, result.evidence)
                if result.outcome is Outcome.UNKNOWN:
                    current = self.move(scope, current, Event.PAUSE, 'paused')
                return current

    def validate(self, scope, task_id):
        with self.uow.project_guard(scope.project):
            with self.uow.transaction():
                task, _, _ = self.load(scope, task_id)
                if task.state is TaskState.RUNNING:
                    task = self.move(scope, task, Event.VALIDATE, 'validating')
                elif task.state is not TaskState.VALIDATING:
                    raise InvalidTransition('Task cannot be validated')
                if not task.all_passed:
                    return task  # explicit correction or failure required
            try:
                evidence = self.validator.validate(task)
            except Exception:
                return task  # no success without evidence
            if type(evidence) is not Digest:
                return task
            with self.uow.transaction():
                current, _, _ = self.load(scope, task_id)
                if current != task:
                    raise InvalidTransition('Validation state changed')
                return self.move(scope, current, Event.COMPLETE, 'completed', evidence=evidence)
