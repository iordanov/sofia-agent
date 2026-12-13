"""Strict offline composition: SQLite, current policy, real clock, UUID4, no live backend."""
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timezone
import fcntl
import os
import stat
from uuid import uuid4
from sofia.domain import Digest, ResourceLimits
from sofia.domain.errors import AccessDenied, RevisionConflict
from sofia.application.errors import SandboxUnavailable, PersistenceError, NotFound
from sofia.application.security import SecureGateway, require_safe_context
from sofia.application.services.security import SecurityService
from sofia.application.services import ApprovalService, AgentOrchestrator, BuildService, TestService
from sofia.adapters.inbound.unix_peer import UnixPeerVerifier
from sofia.adapters.outbound.storage import SQLiteUnitOfWork
from sofia.adapters.outbound.linux import BoundaryAuthorizer
from sofia.adapters.outbound.development import VirtualWorkspace, DevelopmentEngine, OfflineValidator
from sofia.bootstrap import _compose
from .config import Configuration, trusted_ancestors


class Clock:
    def now(self):
        return datetime.now(timezone.utc)


class Ids:
    def new(self):
        return uuid4()


class DisabledModel:
    def propose(self, *args, **kwargs):
        raise SandboxUnavailable('API execution disabled')


class PinnedApprovalService(ApprovalService):
    """Grant only for the already-pinned current virtual workspace revision."""
    def __init__(self, uow, clock, ids, workspace, *, security):
        super().__init__(uow,clock,ids,security=security)
        self.workspace = workspace

    def _grant(self, scope, task, project, policy, action, ttl):
        self.workspace.check_action_pin(scope,action,policy.version)
        return super()._grant(scope,task,project,policy,action,ttl)


class WorkspaceService:
    """Only scoped offline operations; no source content returned to RPC clients."""
    def __init__(self, workspace):
        self.w = workspace
        self.uow = workspace.uow
        self.security = workspace.authorizer.security

    def head(self, scope):
        with self.uow.transaction():
            self.security.access(scope)
            rev, digest = self.w.head(scope.project)
            return {'revision':rev, 'digest':digest.value}

    def stage(self, scope, path, replacement):
        if type(replacement) is not bytes or len(replacement) > 65536:
            raise AccessDenied('Patch content unavailable')
        if replacement:
            require_safe_context(replacement)
        return self.w.stage_patch(scope, path, replacement)

    def pin(self, scope, task_id, action_id):
        with self.uow.transaction():
            self.security.access(scope)
            task = self.uow.tasks.get(task_id)
            if task.project_id != scope.project or task.plan is None:
                raise AccessDenied('Task access denied')
            action = next((a for a in task.plan.actions if a.id == action_id), None)
            if action is None:
                raise NotFound('Action not found')
        rev, digest = self.w.pin(scope, action)
        return {'revision':rev, 'digest':digest.value}

    def report(self, scope, action_id):
        with self.uow.transaction():
            self.security.access(scope)
            raw = self.w.report(scope.project, action_id)
            return {'digest':Digest.of(raw).value, 'bytes':len(raw)}


def _identity(config):
    if (type(config) is not Configuration or os.getuid() != os.geteuid() or
            os.geteuid() == 0 or os.geteuid() != config.service_uid):
        raise AccessDenied('Dedicated nonroot service identity required')
    trusted_ancestors(config.state_dir)
    trusted_ancestors(config.socket)


@contextmanager
def service_lock(config):
    """One active service per private state directory; lock survives until close."""
    _identity(config)
    d = config.state_dir
    st = d.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
        raise PersistenceError('Private state directory required')
    fd = os.open(d/'integration.lock', os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK, 0o600)
    try:
        s = os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1 or s.st_uid != os.geteuid() or stat.S_IMODE(s.st_mode) != 0o600:
            raise PersistenceError('Invalid service lock')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            raise PersistenceError('Service already active') from None
        yield
    finally:
        os.close(fd)


def initialize(config):
    """Explicit one-time offline initialization. No overwrite of an existing database."""
    with service_lock(config):
        if (config.state_dir/'state.sqlite3').exists() or (config.state_dir/'inspection-only').exists():
            raise PersistenceError('Existing state cannot be initialized')
        uow = SQLiteUnitOfWork(config.state_dir)
        workspace = VirtualWorkspace(uow, BoundaryAuthorizer(uow, Clock(), config.engine))
        for project in config.projects:
            uow.register(project, tuple(p for p in config.policies if p.project_id == project.id))
            workspace.seed(project.id, {})
        from .policy_binding import store_binding
        store_binding(uow,config)
        return {'initialized':len(config.projects), 'execution_enabled':False}


def compose_offline(config):
    """Trusted caller holds service_lock until all RPC handling has stopped.

    Never creates a missing database or auto-registers/updates a policy. Checks
    the configured project/policy set against existing rows before recovery.
    """
    _identity(config)
    if not (config.state_dir/'state.sqlite3').is_file():
        raise PersistenceError('Initialize state explicitly')
    uow = SQLiteUnitOfWork(config.state_dir)
    if uow.quarantined:
        raise PersistenceError('Inspection-only database')
    with uow.transaction():
        rows = uow._run('SELECT id FROM projects',()).fetchall()
        if {r[0] for r in rows} != {str(p.id) for p in config.projects}:
            raise RevisionConflict('Configuration project set changed')
        rows = uow._run('SELECT project,actor FROM policies',()).fetchall()
        if set(rows) != {(str(p.project_id),str(p.actor_id)) for p in config.policies}:
            raise RevisionConflict('Configuration policy set changed')
        for project in config.projects:
            if uow.projects.get(project.id) != project:
                raise RevisionConflict('Configuration project changed')
            uow._run('SELECT revision FROM dev_heads WHERE project=?',(str(project.id),)).fetchone() or _missing()
        for policy in config.policies:
            if uow.policies.get(policy.project_id,policy.actor_id) != policy:
                raise RevisionConflict('Configuration policy changed')
    # Persist a digest of effective strict policy, not only the domain action set.
    # The binding is provisioned at initialization; existing v0.9 DBs need explicit
    # migration/registration review, not automatic trust-on-first-use.
    from .policy_binding import check_binding
    check_binding(uow, config)
    for project in config.projects:
        uow.recover_project(project.id)
    clock, ids = Clock(), Ids()
    authorizer = BoundaryAuthorizer(uow, clock, config.engine)
    w = VirtualWorkspace(uow, authorizer)
    security = SecurityService(uow,config.engine)
    limits = ResourceLimits(30,128,100)
    runner = DevelopmentEngine(w)
    validator = OfflineValidator()
    model = DisabledModel()
    services = _compose(uow, clock, ids, runner, validator, model, limits, security)
    approvals = PinnedApprovalService(uow,clock,ids,w,security=security)
    dispatcher = AgentOrchestrator(uow,clock,approvals,runner,validator,limits,
        security=security,dispatch_check=w.check_action_pin)
    # The model routes are not reachable; its backend cannot call a network.
    services = replace(services,workspace=WorkspaceService(w),approvals=approvals,development=dispatcher,
                       builds=BuildService(dispatcher),tests=TestService(dispatcher))
    return SecureGateway(services, config.engine, UnixPeerVerifier(config.peers), uow.security_audit, clock)


def _missing():
    raise PersistenceError('Workspace not initialized')
