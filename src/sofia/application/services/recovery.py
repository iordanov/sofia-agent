"""Recovery never dispatches actions. Unknown outcomes require observation."""
from sofia.domain import TaskState, Event, Outcome, Digest, ExecutionResult
from sofia.domain.errors import InvalidTransition
from ..dto import StopReport
from .common import Core

class RecoveryService(Core):
    def __init__(self, uow, clock, runner, *, security=None):
        super().__init__(uow, clock, security=security)
        self.runner = runner

    def recover(self, scope, task_id):
        with self.uow.project_guard(scope.project):
            with self.uow.transaction():
                task, _, _ = self.load(scope, task_id)
                if task.state not in (TaskState.RUNNING, TaskState.PAUSED, TaskState.CANCELLING):
                    raise InvalidTransition('Task cannot be recovered')
                if task.state is TaskState.RUNNING:
                    if not task.intent and not task.has_unknown:
                        raise InvalidTransition('No unresolved execution')
                    task = self.move(scope, task, Event.PAUSE, 'paused')
                if task.intent:
                    intent = task.intent
                else:
                    unknown = next((r for r in task.results if r.outcome is Outcome.UNKNOWN), None)
                    if unknown is None:
                        return task
                    intent = self.uow.intents.get(task.id, unknown.action_id)
            try:
                result = self.runner.inspect(intent)
            except Exception:
                result = None
            if (type(result) is not ExecutionResult or result.action_id != intent.action_id or
                    result.outcome is Outcome.UNKNOWN or result.evidence is None):
                return task
            with self.uow.transaction():
                current, _, _ = self.load(scope, task_id)
                if current != task:
                    raise InvalidTransition('Recovery state changed')
                return self._record(scope, current, result)

    def _record(self, scope, task, result):
        if task.intent:
            updated = task.record_result(result, expected_revision=task.revision)
        else:
            updated = task.reconcile_unknown(result, expected_revision=task.revision, recovery_evidence=result.evidence)
        return self.save(scope, task, updated, 'reconciled', result.action_id, result.evidence)

    def resume(self, scope, task_id):
        with self.uow.project_guard(scope.project), self.uow.transaction():
            task, _, _ = self.load(scope, task_id)
            # Evidence here certifies only the persisted checkpoint, not a physical process observation.
            evidence = Digest.canonical({'task': str(task.id), 'revision': task.revision, 'checkpoint': 'resolved'})
            return self.move(scope, task, Event.RESUME, 'resumed', evidence=evidence)

    def replan(self, scope, task_id):
        with self.uow.project_guard(scope.project), self.uow.transaction():
            task, _, _ = self.load(scope, task_id)
            # Use explicit operator replan only when previous actions are resolved.
            evidence = Digest.canonical({'task': str(task.id), 'revision': task.revision, 'checkpoint': 'replan'})
            return self.move(scope, task, Event.REPLAN, 'replan', evidence=evidence)

    def cancel(self, scope, task_id):
        with self.uow.project_guard(scope.project):
            with self.uow.transaction():
                task, _, _ = self.load(scope, task_id)
                if task.state is not TaskState.CANCELLING:
                    task = self.move(scope, task, Event.CANCEL, 'cancelling')
            try:
                report = self.runner.stop(task)
            except Exception:
                return task
            if type(report) is not StopReport or not report.stopped:
                return task
            with self.uow.transaction():
                current, _, _ = self.load(scope, task_id)
                if current != task:
                    raise InvalidTransition('Cancellation state changed')
                if current.intent or current.has_unknown:
                    result = report.result
                    expected = current.intent.action_id if current.intent else next(r.action_id for r in current.results if r.outcome is Outcome.UNKNOWN)
                    if (type(result) is not ExecutionResult or result.action_id != expected or result.outcome is Outcome.UNKNOWN or result.evidence is None):
                        return current
                    current = self._record(scope, current, result)
                if current.has_unknown:
                    return current
                return self.move(scope, current, Event.STOPPED, 'cancelled', evidence=report.evidence)
