"""Shared access checks and atomic task/audit updates."""
from sofia.domain import TaskId
from sofia.domain.errors import AccessDenied
from ..dto import Scope, AuditEvent
from ..errors import NotFound
from ..ports import UnitOfWork, Clock
from .security import SecurityService

class Core:
    def __init__(self, uow: UnitOfWork, clock: Clock, *, security=None):
        self.uow, self.clock = uow, clock
        self.security = SecurityService(uow) if security is None else security

    def access(self, scope: Scope):
        return self.security.access(scope)

    def load(self, scope: Scope, task_id: TaskId):
        project, policy = self.access(scope)
        task = self.uow.tasks.get(task_id)
        if task.project_id != scope.project:
            raise AccessDenied('Task access denied')
        return task, project, policy

    def audit(self, scope, task, kind, action=None, evidence=None):
        self.uow.audit.append(AuditEvent(scope, task.id, task.revision, kind, self.clock.now(), action, evidence))

    def save(self, scope, before, after, kind, action=None, evidence=None):
        self.uow.tasks.save(after, before.revision)
        self.audit(scope, after, kind, action, evidence)
        return after

    def move(self, scope, task, event, kind, **kwargs):
        return self.save(scope, task, task.transition(event, expected_revision=task.revision, **kwargs), kind, evidence=kwargs.get('evidence'))

    @staticmethod
    def action(task, action_id):
        if task.plan:
            for action in task.plan.actions:
                if action.id == action_id:
                    return action
        raise NotFound('Action not in current plan')

    def decision(self, policy, scope, project, action):
        return self.security.require(policy, scope, project, action)
