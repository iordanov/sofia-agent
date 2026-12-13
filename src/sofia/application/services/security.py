"""Application authorization boundary using domain policy; no authentication or OS enforcement."""
from sofia.domain import Project, Policy, Decision, ActionKind
from sofia.domain.errors import AccessDenied
from ..errors import NotFound
from ..dto import Scope
from ..ports import UnitOfWork
from ..security import PolicyEngine, Role, require_safe_context

class SecurityService:
    def __init__(self, uow: UnitOfWork, engine: PolicyEngine | None = None):
        if engine is not None and type(engine) is not PolicyEngine:
            raise ValueError("PolicyEngine required")
        self.uow, self.engine = uow, engine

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
        if self.engine is not None and not self.engine.access(scope.actor, project):
            raise AccessDenied("Project access denied")
        return project, policy

    def evaluate(self, policy, scope, project, action):
        decision = (policy.evaluate(scope.actor, project, action) if self.engine is None
                    else self.engine.evaluate(policy, scope.actor, project, action))
        return decision if type(decision) is Decision else Decision.DENY

    def require(self, policy, scope, project, action):
        decision = self.evaluate(policy, scope, project, action)
        if decision is Decision.DENY:
            raise AccessDenied('Action denied')
        return decision

    def require_approver(self, scope):
        if self.engine is not None and not {Role.OPERATOR, Role.APPROVER} <= self.engine.roles(scope.actor, scope.project):
            raise AccessDenied('Approval permission denied')

    def check_limits(self, project, limits):
        if self.engine is not None and not self.engine.permits_limits(project, limits):
            raise AccessDenied('Resource limits denied')

    def check_context(self, context, max_bytes=65536):
        if self.engine is not None:
            require_safe_context(context, max_bytes)

    def check_plan(self, policy, scope, project, plan):
        if self.engine is not None:
            for action in plan.actions:
                if action.kind is ActionKind.MODEL_CONTEXT or self.evaluate(policy, scope, project, action) is Decision.DENY:
                    raise AccessDenied('Plan contains denied action')
