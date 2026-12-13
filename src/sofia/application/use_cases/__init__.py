"""Inbound facade with explicit service boundaries; no adapter imports."""
from dataclasses import dataclass
from ..services import TaskService, ApprovalService, AgentOrchestrator, RecoveryService, PlanningService, ProjectService, MemoryService, BuildService, TestService

@dataclass(frozen=True, slots=True)
class UseCases:
    tasks: TaskService
    approvals: ApprovalService
    development: AgentOrchestrator
    recovery: RecoveryService
    planning: PlanningService
    projects: ProjectService
    memory: MemoryService
    builds: BuildService
    tests: TestService
    workspace: object | None = None  # optional offline integration facade
