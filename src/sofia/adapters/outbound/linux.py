"""Experimental ExecutionPort adapter; no production composition or remote listener.

Rechecks committed intent, strict policy, exact action, proof, limits, and consumed
approval. Persistent stores can claim dispatch and record observations; fake stores
retain process-local replay state. Authenticated worker IPC is still required. Build/Test authorization is checked but dispatch is deliberately blocked
until the worker is in a separate process with authenticated transport.
"""
from dataclasses import dataclass
import os
from threading import Lock
from sofia.application.dto import AuthorizedAction, StopReport
from sofia.application.errors import SandboxUnavailable
from sofia.application.security import PolicyEngine
from sofia.application.security.rules import safe_path
from sofia.application.services.security import SecurityService
from sofia.domain import (ActionKind, Decision, Digest, ExecutionIntent, ExecutionResult,
                          Outcome, ProjectId, TaskState)
from sofia.infrastructure.linux.filesystem import ReadOnlyRoot
from sofia.infrastructure.linux.preflight import status


@dataclass(frozen=True, slots=True)
class WorkspaceBinding:
    project: ProjectId
    root_id: str
    root: ReadOnlyRoot

    def __post_init__(self):
        if (type(self.project) is not ProjectId or type(self.root_id) is not str or
                type(self.root) is not ReadOnlyRoot):
            raise ValueError('Invalid trusted workspace binding')


class BoundaryAuthorizer:
    def __init__(self, uow, clock, engine):
        if type(engine) is not PolicyEngine:
            raise ValueError('Strict policy engine required')
        self.uow, self.clock = uow, clock
        self.security = SecurityService(uow, engine)
        self.engine = engine

    def verify(self, spec, *, claim=False):
        with self.uow.transaction():
            return self.verify_in_transaction(spec, claim=claim)

    def verify_in_transaction(self, spec, *, claim=False, development=False):
        """Only the isolated SQLite development adapter opts into virtual mutations."""
        allowed = {ActionKind.READ_FILE, ActionKind.SYSTEM_STATUS, ActionKind.BUILD, ActionKind.TEST}
        if development is True:
            allowed = {ActionKind.READ_FILE, ActionKind.APPLY_PATCH, ActionKind.DELETE,
                       ActionKind.BUILD, ActionKind.TEST, ActionKind.GIT_COMMIT, ActionKind.RESTORE}
        if type(spec) is not AuthorizedAction or spec.action.kind not in allowed:
            raise SandboxUnavailable('Unsupported execution action')
        project, policy = self.security.access(spec.scope)
        task = self.uow.tasks.get(spec.action.task_id)
        self.security.check_limits(project, spec.limits)
        decision = self.security.evaluate(policy, spec.scope, project, spec.action)
        if (decision not in (Decision.ALLOW, Decision.REVIEW) or policy.version != spec.policy_version or
                task.project_id != project.id or task.state is not TaskState.RUNNING or
                task.plan is None or spec.action not in task.plan.actions or task.intent is None or
                task.intent != ExecutionIntent(spec.action.id, spec.action.digest, spec.evidence) or
                self.uow.intents.get(task.id, spec.action.id) != task.intent):
            raise SandboxUnavailable('Intent or policy mismatch')
        if decision is Decision.REVIEW:
            approval = self.uow.approvals.get(spec.approval_id)
            if (approval.consumed_at is None or approval.revoked or approval.action_digest != spec.action.digest or
                    approval.action_id != spec.action.id or approval.project_id != spec.scope.project or
                    approval.actor_id != spec.scope.actor or approval.policy_version != spec.policy_version or
                    not approval.consumed_at <= self.clock.now() < approval.expires_at):
                raise SandboxUnavailable('Approval mismatch')
        elif spec.approval_id is not None:
            raise SandboxUnavailable('Unexpected approval')
        limits = spec.limits
        proof = Digest.canonical({'actor': str(spec.scope.actor), 'project': str(spec.scope.project),
                'action': spec.action.digest.value, 'policy': spec.policy_version.value,
                'approval': str(spec.approval_id) if spec.approval_id else None,
                'limits': [limits.timeout_seconds, limits.memory_mib, limits.cpu_percent,
                           limits.output_bytes, limits.max_processes, limits.disk_bytes]})
        if proof != spec.evidence:
            raise SandboxUnavailable('Authorization evidence mismatch')
        rules = self.engine.rules_for(project.id)
        argv = None
        if spec.action.kind in (ActionKind.BUILD, ActionKind.TEST):
            matches = [p.argv for p in rules.profiles if p.permits(spec.action) and p.argv in rules.commands]
            if len(matches) != 1:
                raise SandboxUnavailable('Pinned command missing')
            argv = matches[0]
        if claim and hasattr(self.uow.intents, "claim_dispatch"):
            self.uow.intents.claim_dispatch(task.id, task.intent)
        return project, argv


class LinuxExecutionAdapter:
    """Local prototype implementing the execution contract, not a production broker."""
    def __init__(self, authorizer, bindings):
        if (type(authorizer) is not BoundaryAuthorizer or type(bindings) is not tuple or
                any(type(b) is not WorkspaceBinding for b in bindings) or
                len({b.project for b in bindings}) != len(bindings)):
            raise ValueError('Trusted adapter configuration required')
        self.authorizer, self.bindings = authorizer, bindings
        self._lock = Lock()
        self._claimed = set()
        self._observed = {}

    def start(self, spec):
        try:
            project, argv = self.authorizer.verify(spec, claim=True)
            if os.getuid() == 0 or os.geteuid() == 0 or os.getuid() != os.geteuid():
                raise SandboxUnavailable('Unprivileged agent identity required')
            binding = next((b for b in self.bindings if b.project == project.id and b.root_id == project.root_id), None)
            if binding is None:
                raise SandboxUnavailable('Workspace not registered')
            with self._lock:
                if spec.action.id in self._claimed:
                    raise SandboxUnavailable('Execution already claimed')
                self._claimed.add(spec.action.id)
            action = spec.action
            if action.kind is ActionKind.READ_FILE:
                if not safe_path(action.payload.path):
                    raise SandboxUnavailable('Path not allowed')
                expected = action.payload.expected_digest
                data = binding.root.read(action.payload.path.value, min(spec.limits.output_bytes, 16*1024*1024),
                                         expected.value if expected else None)
                result = ExecutionResult(action.id, Outcome.PASS, Digest.of(data))
            elif action.kind is ActionKind.SYSTEM_STATUS:
                result = ExecutionResult(action.id, Outcome.PASS, Digest.canonical(status()))
            else:
                # Never put agent state in the worker supervisor's process. The
                # standalone SandboxWorker is deliberately not callable here.
                raise SandboxUnavailable('Authenticated worker transport not implemented')
            if hasattr(self.authorizer.uow.intents, 'record_observed'):
                with self.authorizer.uow.transaction():
                    self.authorizer.uow.intents.record_observed(action.task_id,
                        ExecutionIntent(action.id, action.digest, spec.evidence), result)
            with self._lock:
                self._observed[(action.digest, spec.evidence)] = result
            return result
        except Exception:
            # Orchestrator treats failure/uncertain cleanup as UNKNOWN; never auto-replay.
            raise SandboxUnavailable('Linux execution unavailable or unconfirmed') from None

    def inspect(self, intent):
        if type(intent) is not ExecutionIntent:
            return None
        if hasattr(self.authorizer.uow.intents, "observed"):
            with self.authorizer.uow.transaction():
                return self.authorizer.uow.intents.observed(intent)
        with self._lock:
            result = self._observed.get((intent.action_digest, intent.authorization_evidence))
            return result if result is not None and result.action_id == intent.action_id else None

    def stop(self, task):
        # Synchronous adapter has no authenticated live handle across processes yet.
        # Never signal a caller-provided PID or claim a stop without evidence.
        return StopReport(False)
