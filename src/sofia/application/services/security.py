"""Application authorization boundary using domain policy; no authentication or OS enforcement."""
from sofia.domain import Project, Policy, Decision
from sofia.domain.errors import AccessDenied
from ..errors import NotFound
from ..dto import Scope
from ..ports import UnitOfWork

class SecurityService:
    def __init__(self, uow: UnitOfWork):
        self.uow = uow

    def access(self, scope: Scope):
        """Called in a UoW transaction. Scope must come from a trusted inbound adapter."""
        if type(scope) is not Scope:
            raise AccessDenied('Project access denied')
        try:
            project = self.uow.projects.get(scope.project)
            policy = self.uow.policies.get(scope.project, scope.actor)
        except NotFound:
            raise AccessDenied('Project access denied') from None
        if (type(project) is not Project or type(policy) is not Policy or project.id != scope.project or
                policy.project_id != scope.project or policy.actor_id != scope.actor or
                policy.version != project.policy_version):
            raise AccessDenied('Project access denied')
        return project, policy

    @staticmethod
    def evaluate(policy, scope, project, action):
        decision = policy.evaluate(scope.actor, project, action)
        return decision if type(decision) is Decision else Decision.DENY

    def require(self, policy, scope, project, action):
        decision = self.evaluate(policy, scope, project, action)
        if decision is Decision.DENY:
            raise AccessDenied('Action denied')
        return decision
