"""Only a test composition root; deliberately no production startup."""
from sofia.application.use_cases import UseCases
from sofia.application.services import (TaskService, ApprovalService, AgentOrchestrator,
    RecoveryService, PlanningService, ProjectService, MemoryService, BuildService, TestService)
from sofia.domain import ResourceLimits

def compose_for_tests(uow, clock, ids, runner, validator, model, limits=None):
    limits = limits if limits is not None else ResourceLimits(30, 128, 100)
    if type(limits) is not ResourceLimits:
        raise ValueError('ResourceLimits required')
    approvals = ApprovalService(uow, clock, ids)
    dispatcher = AgentOrchestrator(uow, clock, approvals, runner, validator, limits)
    return UseCases(TaskService(uow, clock, ids), approvals, dispatcher,
                    RecoveryService(uow, clock, runner), PlanningService(uow, clock, approvals, model, limits),
                    ProjectService(uow, clock), MemoryService(uow, clock), BuildService(dispatcher), TestService(dispatcher))
