"""In-memory test doubles, never suitable for production authorization or execution."""
from contextlib import contextmanager
from datetime import datetime
from threading import RLock, Lock, local
from uuid import UUID
from sofia.domain import Digest, ExecutionResult, Outcome, Decision, ActionKind, TaskState
from sofia.domain.errors import RevisionConflict
from sofia.application.dto import StopReport, AuthorizedAction
from sofia.application.errors import NotFound, LeaseConflict, PersistenceError, SandboxUnavailable

class _Repo:
    def __init__(self, uow, name):
        self.uow, self.name = uow, name
    @property
    def data(self):
        self.uow.require_transaction()
        return self.uow.state[self.name]
    def get(self, key):
        try:
            return self.data[key]
        except KeyError:
            raise NotFound('Record not found') from None
    def insert(self, key, item):
        if key in self.data:
            raise RevisionConflict('Record already exists')
        self.data[key] = item

class _Tasks(_Repo):
    def unresolved(self, project, excluding):
        return any(t.project_id == project and t.id != excluding and (t.intent is not None or t.has_unknown) for t in self.data.values())
    def add(self, task):
        self.insert(task.id, task)
    def save(self, task, expected_revision):
        before = self.get(task.id)
        if before.revision != expected_revision or task.revision != expected_revision + 1 or before.project_id != task.project_id:
            raise RevisionConflict('Task revision conflict')
        self.data[task.id] = task

class _Policies(_Repo):
    def get(self, project, actor):
        return super().get((project, actor))

class _Approvals(_Repo):
    def add(self, approval):
        self.insert(approval.id, approval)
    def replace(self, before, after):
        if self.get(before.id) != before or before.id != after.id:
            raise RevisionConflict('Approval changed')
        self.data[before.id] = after

class _Budgets(_Repo):
    def add(self, task, budget):
        self.insert(task, budget)
    def save(self, task, before, after):
        if self.get(task) != before:
            raise RevisionConflict('Budget changed')
        self.data[task] = after

class _Requests(_Repo):
    def claim(self, request, task=None, reservation=None):
        self.insert(request, True)
    def claim_dispatch(self, request):
        if self.get(request) is not True:
            raise RevisionConflict('Model request already dispatched')
        self.data[request] = False

class _Intents(_Repo):
    def add(self, task, intent):
        self.insert((task, intent.action_id), intent)
    def get(self, task, action):
        return super().get((task, action))

class _Memory(_Repo):
    def append(self, entry):
        key = (entry.project_id, entry.revision)
        current = self.query(entry.project_id)
        if entry.revision != len(current) + 1:
            raise RevisionConflict('Memory revision conflict')
        self.insert(key, entry)
    def query(self, project):
        return tuple(sorted((v for (p, _), v in self.data.items() if p == project), key=lambda x: x.revision))

class _Audit(_Repo):
    def append(self, event):
        if self.uow.fail_audit_kind == event.kind:
            raise PersistenceError('Injected audit failure')
        self.data[len(self.data)] = event

class MemoryUnitOfWork:
    """Transaction rollback and per-project exclusion in this process only."""
    def __init__(self, projects=(), policies=()):
        self._lock = RLock()
        self._local = local()
        self._guards_lock = Lock()
        self._guards = {}
        self.state = {k: {} for k in ('projects','tasks','policies','approvals','audit','budgets','model_requests','intents','memory')}
        self.state['projects'] = {p.id: p for p in projects}
        self.state['policies'] = {(p.project_id, p.actor_id): p for p in policies}
        self.projects = _Repo(self, 'projects')
        self.tasks = _Tasks(self, 'tasks')
        self.policies = _Policies(self, 'policies')
        self.approvals = _Approvals(self, 'approvals')
        self.audit = _Audit(self, 'audit')
        self.budgets = _Budgets(self, 'budgets')
        self.model_requests = _Requests(self, 'model_requests')
        self.intents = _Intents(self, 'intents')
        self.memory = _Memory(self, 'memory')
        self.fail_audit_kind = None

    @property
    def in_transaction(self):
        return getattr(self._local, 'active', False)
    def require_transaction(self):
        if not self.in_transaction:
            raise PersistenceError('Transaction required')

    @contextmanager
    def transaction(self):
        if self.in_transaction:
            raise PersistenceError('Nested transaction not supported')
        with self._lock:
            backup = {k: v.copy() for k, v in self.state.items()}
            self._local.active = True
            try:
                yield
            except BaseException:
                self.state = backup
                raise
            finally:
                self._local.active = False

    @contextmanager
    def project_guard(self, project):
        if self.in_transaction:
            raise PersistenceError('Acquire lease before transaction')
        with self._guards_lock:
            guard = self._guards.setdefault(project, Lock())
        if not guard.acquire(blocking=False):
            raise LeaseConflict('Project operation in progress')
        try:
            yield
        finally:
            guard.release()

    def events(self):
        with self.transaction():
            return tuple(self.audit.data.values())

class FixedClock:
    def __init__(self, now: datetime):
        self.value = now
    def now(self):
        return self.value

class SequentialIds:
    def __init__(self, start=1000):
        self.value = start
        self.lock = Lock()
    def new(self):
        with self.lock:
            self.value += 1
            return UUID(int=self.value)

class FakeRunner:
    """No subprocess, filesystem, network or real build; scripted result per action."""
    def __init__(self, uow):
        self.uow = uow
        self.calls = []
        self.dispatched = set()
        self.security = None
        self.security_clock = None
        self._dispatch_lock = Lock()
        self.results = {}
        self.observed = {}
        self.stop_report = StopReport(False)
        self.inspections = []
        self.stops = []
    def start(self, spec):
        if type(spec) is not AuthorizedAction or spec.action.kind is ActionKind.MODEL_CONTEXT:
            raise SandboxUnavailable('Invalid execution request')
        if self.uow.in_transaction:
            raise AssertionError('I/O inside transaction')
        with self.uow.transaction():
            task = self.uow.tasks.get(spec.action.task_id)
            project = self.uow.projects.get(spec.scope.project)
            policy = self.uow.policies.get(spec.scope.project, spec.scope.actor)
            decision = (policy.evaluate(spec.scope.actor, project, spec.action) if self.security is None
                        else self.security.evaluate(policy, spec.scope, project, spec.action))
            if self.security is not None:
                self.security.check_limits(project, spec.limits)
            if policy.version != spec.policy_version or decision not in (Decision.ALLOW, Decision.REVIEW):
                raise SandboxUnavailable('Policy mismatch')
            if decision is Decision.REVIEW:
                approval = self.uow.approvals.get(spec.approval_id)
                if (approval.consumed_at is None or approval.revoked or approval.action_digest != spec.action.digest or
                        approval.action_id != spec.action.id or approval.project_id != spec.scope.project or
                        approval.actor_id != spec.scope.actor or approval.policy_version != spec.policy_version or
                        (self.security_clock is not None and not approval.consumed_at <= self.security_clock.now() < approval.expires_at)):
                    raise SandboxUnavailable('Approval mismatch')
            if (task.project_id != spec.scope.project or task.intent is None or task.intent.action_id != spec.action.id or
                    task.intent.action_digest != spec.action.digest or task.intent.authorization_evidence != spec.evidence):
                raise SandboxUnavailable('No matching intent')
            proof = Digest.canonical({'actor': str(spec.scope.actor), 'project': str(spec.scope.project),
                'action': spec.action.digest.value, 'policy': spec.policy_version.value,
                'approval': str(spec.approval_id) if spec.approval_id else None,
                'limits': [spec.limits.timeout_seconds, spec.limits.memory_mib, spec.limits.cpu_percent,
                           spec.limits.output_bytes, spec.limits.max_processes, spec.limits.disk_bytes]})
            if proof != spec.evidence or (decision is Decision.ALLOW and spec.approval_id is not None):
                raise SandboxUnavailable('Authorization evidence mismatch')
        with self._dispatch_lock:
            if spec.action.digest in self.dispatched:
                raise SandboxUnavailable('Intent already dispatched')
            self.dispatched.add(spec.action.digest)
            self.calls.append(spec)
        result = self.results.get(spec.action.id)
        if isinstance(result, BaseException):
            raise result
        if callable(result):
            result = result(spec)
        if result is None:
            raise SandboxUnavailable('No scripted execution')
        if type(result) is ExecutionResult:
            self.observed[spec.action.digest] = result
        return result
    def inspect(self, intent):
        self.inspections.append(intent)
        return self.observed.get(intent.action_digest)
    def stop(self, task):
        self.stops.append(task.id)
        return self.stop_report

class FakeValidator:
    def __init__(self):
        self.evidence = None
        self.calls = []
    def validate(self, task):
        self.calls.append(task.id)
        if isinstance(self.evidence, Exception):
            raise self.evidence
        return self.evidence

class FakeModel:
    def __init__(self, uow):
        self.uow = uow
        self.reply = None
        self.calls = []
        self.security = None
        self.security_clock = None
        self._dispatch_lock = Lock()
    def propose(self, spec, context, reservation):
        if type(spec) is not AuthorizedAction or spec.action.kind is not ActionKind.MODEL_CONTEXT or type(context) is not bytes:
            raise SandboxUnavailable('Invalid model request')
        if self.uow.in_transaction:
            raise AssertionError('Model I/O inside transaction')
        with self.uow.transaction():
            task = self.uow.tasks.get(spec.action.task_id)
            project = self.uow.projects.get(spec.scope.project)
            policy = self.uow.policies.get(spec.scope.project, spec.scope.actor)
            approval = self.uow.approvals.get(spec.approval_id)
            budget = self.uow.budgets.get(task.id)
            decision = (policy.evaluate(spec.scope.actor, project, spec.action) if self.security is None
                        else self.security.evaluate(policy, spec.scope, project, spec.action))
            if self.security is not None:
                self.security.check_limits(project, spec.limits)
                self.security.check_context(context)
            if (task.state is not TaskState.PLANNING or task.project_id != project.id or
                    spec.action.kind is not ActionKind.MODEL_CONTEXT or policy.version != spec.policy_version or
                    decision is not Decision.REVIEW or
                    approval.consumed_at is None or approval.revoked or approval.action_digest != spec.action.digest or
                    approval.actor_id != spec.scope.actor or approval.policy_version != spec.policy_version or
                    approval.action_id != spec.action.id or approval.project_id != spec.scope.project or
                    (self.security_clock is not None and not approval.consumed_at <= self.security_clock.now() < approval.expires_at) or
                    spec.action.payload.definition_digest != Digest.of(context) or budget.reserved != reservation or
                    not self.uow.model_requests.get(spec.action.id)):
                raise SandboxUnavailable('Model authorization mismatch')
            proof = Digest.canonical({'request': spec.action.digest.value, 'approval': str(approval.id),
                'policy': policy.version.value, 'actor': str(spec.scope.actor), 'reservation': reservation})
            if proof != spec.evidence:
                raise SandboxUnavailable('Model evidence mismatch')
        with self._dispatch_lock:
            if any(previous.action.digest == spec.action.digest for previous, _, _ in self.calls):
                raise SandboxUnavailable('Request already dispatched')
            self.calls.append((spec, Digest.of(context), reservation))
        if isinstance(self.reply, BaseException):
            raise self.reply
        return self.reply


class FakePeerVerifier:
    """Identity-only peer handles for tests, not credentials or real authentication."""
    def __init__(self, pairs):
        self._pairs = tuple(pairs)
    def identify(self, peer):
        return next((actor for handle, actor in self._pairs if peer is handle), None)


class MemorySecurityAudit:
    """Process-local, typed security events; no durability guarantee."""
    def __init__(self):
        self.events = []
        self.fail = False
        self._lock = Lock()
    def append(self, event):
        from sofia.application.security import SecurityEvent
        if self.fail or type(event) is not SecurityEvent:
            raise PersistenceError('Security audit unavailable')
        with self._lock:
            self.events.append(event)
