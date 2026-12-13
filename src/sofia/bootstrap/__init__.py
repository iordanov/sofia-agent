"""Test composition roots only. No production startup or real execution."""
from sofia.application.use_cases import UseCases
from sofia.application.services import (TaskService, ApprovalService, AgentOrchestrator,
    RecoveryService, PlanningService, ProjectService, MemoryService, BuildService, TestService, SecurityService)
from sofia.application.security import PolicyEngine, SecureGateway
from sofia.domain import ResourceLimits


def _compose(uow, clock, ids, runner, validator, model, limits, security):
    limits = limits if limits is not None else ResourceLimits(30, 128, 100)
    if type(limits) is not ResourceLimits:
        raise ValueError('ResourceLimits required')
    approvals = ApprovalService(uow, clock, ids, security=security)
    dispatcher = AgentOrchestrator(uow, clock, approvals, runner, validator, limits, security=security)
    return UseCases(TaskService(uow, clock, ids, security=security), approvals, dispatcher,
                    RecoveryService(uow, clock, runner, security=security),
                    PlanningService(uow, clock, approvals, model, limits, security=security),
                    ProjectService(uow, clock, security=security), MemoryService(uow, clock, security=security),
                    BuildService(dispatcher), TestService(dispatcher))


def compose_for_tests(uow, clock, ids, runner, validator, model, limits=None):
    """Legacy v0.4 test fixture only, deliberately does not enforce v0.5 rules."""
    return _compose(uow, clock, ids, runner, validator, model, limits, SecurityService(uow))


def compose_secure_for_tests(uow, clock, ids, runner, validator, model, *, engine, verifier, audit, limits=None):
    """Return only authenticated gateway; bind the same policy to fake adapter boundaries."""
    from sofia.adapters.outbound.fakes import MemoryUnitOfWork, FakeRunner, FakeValidator, FakeModel
    if (type(engine) is not PolicyEngine or type(uow) is not MemoryUnitOfWork or
        type(runner) is not FakeRunner or type(model) is not FakeModel or type(validator) is not FakeValidator or
        runner.uow is not uow or model.uow is not uow or verifier is None or audit is None or
        runner.security is not None or model.security is not None):
        raise ValueError('Secure test wiring requires isolated fake adapters and security configuration')
    security = SecurityService(uow, engine)
    services = _compose(uow, clock, ids, runner, validator, model, limits, security)
    runner.security = model.security = security
    runner.security_clock = model.security_clock = clock
    return SecureGateway(services, engine, verifier, audit, clock)
