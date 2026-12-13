"""Inbound authorization facade; transport authentication is an injected contract.

The peer object MUST be produced by a trusted transport, not a model or client JSON.
No socket, real authentication, credentials or production listener in this module.
"""
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Protocol
from sofia.domain import ActorId, ProjectId
from sofia.domain.errors import AccessDenied, AuthorizationError
from sofia.domain.values import utc
from ..dto import Scope
from .rules import Role, PolicyEngine


class PeerVerifier(Protocol):
    def identify(self, peer: object) -> ActorId | None: ...


class Operation(str, Enum):
    TASK_GET = 'task_get'
    PROJECT_GET = 'project_get'
    MEMORY_QUERY = 'memory_query'
    TASK_CREATE = 'task_create'
    BEGIN_PLAN = 'begin_plan'
    ACCEPT_PLAN = 'accept_plan'
    START = 'start'
    PAUSE = 'pause'
    CORRECT = 'correct'
    FAIL = 'fail'
    STEP = 'step'
    VALIDATE = 'validate'
    BUILD = 'build'
    TEST = 'test'
    RECOVER = 'recover'
    RESUME = 'resume'
    REPLAN = 'replan'
    CANCEL = 'cancel'
    MODEL_PROPOSE = 'model_propose'
    MEMORY_APPEND = 'memory_append'
    GRANT = 'grant'
    GRANT_MODEL = 'grant_model'
    REVOKE = 'revoke'
    WORKSPACE_HEAD = 'workspace_head'
    STAGE_PATCH = 'stage_patch'
    PIN = 'pin'
    REPORT = 'report'


# Explicit routes; never resolve arbitrary client-provided attributes.
_ROUTES = {
    Operation.TASK_GET: ('tasks','get',Role.VIEWER),
    Operation.PROJECT_GET: ('projects','get',Role.VIEWER),
    Operation.MEMORY_QUERY: ('memory','query',Role.VIEWER),
    Operation.TASK_CREATE: ('tasks','create',Role.OPERATOR),
    Operation.BEGIN_PLAN: ('tasks','begin_plan',Role.OPERATOR),
    Operation.ACCEPT_PLAN: ('tasks','accept_plan',Role.OPERATOR),
    Operation.START: ('tasks','start',Role.OPERATOR),
    Operation.PAUSE: ('tasks','pause',Role.OPERATOR),
    Operation.CORRECT: ('tasks','correct',Role.OPERATOR),
    Operation.FAIL: ('tasks','fail',Role.OPERATOR),
    Operation.STEP: ('development','step',Role.OPERATOR),
    Operation.VALIDATE: ('development','validate',Role.OPERATOR),
    Operation.BUILD: ('builds','build',Role.OPERATOR),
    Operation.TEST: ('tests','run',Role.OPERATOR),
    Operation.RECOVER: ('recovery','recover',Role.OPERATOR),
    Operation.RESUME: ('recovery','resume',Role.OPERATOR),
    Operation.REPLAN: ('recovery','replan',Role.OPERATOR),
    Operation.CANCEL: ('recovery','cancel',Role.OPERATOR),
    Operation.MODEL_PROPOSE: ('planning','propose',Role.OPERATOR),
    Operation.MEMORY_APPEND: ('memory','append',Role.OPERATOR),
    Operation.GRANT: ('approvals','grant',Role.APPROVER),
    Operation.GRANT_MODEL: ('approvals','grant_model',Role.APPROVER),
    Operation.REVOKE: ('approvals','revoke',Role.APPROVER),
    Operation.WORKSPACE_HEAD: ('workspace','head',Role.VIEWER),
    Operation.STAGE_PATCH: ('workspace','stage',Role.OPERATOR),
    Operation.PIN: ('workspace','pin',Role.OPERATOR),
    Operation.REPORT: ('workspace','report',Role.VIEWER),
}


class SecurityEventKind(str, Enum):
    UNAUTHENTICATED = 'unauthenticated'
    DENIED = 'denied'
    ADMITTED = 'admitted'  # NOT proof of successful execution
    REJECTED = 'rejected'


@dataclass(frozen=True, slots=True)
class SecurityEvent:
    at: datetime
    kind: SecurityEventKind
    actor: ActorId | None
    project: ProjectId | None
    operation: Operation | None
    def __post_init__(self):
        object.__setattr__(self, 'at', utc(self.at))
        if (type(self.kind) is not SecurityEventKind or
            (self.actor is not None and type(self.actor) is not ActorId) or
            (self.project is not None and type(self.project) is not ProjectId) or
            (self.operation is not None and type(self.operation) is not Operation)):
            raise ValueError('Invalid security event')


class SecurityAuditPort(Protocol):
    def append(self, event: SecurityEvent) -> None: ...


class SecureGateway:
    def __init__(self, use_cases, engine: PolicyEngine, verifier: PeerVerifier, audit: SecurityAuditPort, clock):
        self._use_cases, self._engine, self._verifier, self._audit, self._clock = use_cases, engine, verifier, audit, clock
    def _record(self, kind, actor, project, operation):
        # No raw peer, context, arguments, exceptions or arbitrary message fields.
        self._audit.append(SecurityEvent(self._clock.now(), kind, actor,
            project if type(project) is ProjectId else None,
            operation if type(operation) is Operation else None))
    def invoke(self, peer, project, operation, *args, **kwargs):
        try:
            actor = self._verifier.identify(peer)
        except Exception:
            actor = None
        if type(actor) is not ActorId:
            self._record(SecurityEventKind.UNAUTHENTICATED, None, project, operation)
            raise AccessDenied('Authentication required')
        route = _ROUTES.get(operation) if type(operation) is Operation else None
        roles = self._engine.roles(actor, project) if type(project) is ProjectId else frozenset()
        allowed = bool(route and roles and (
            (route[2] is Role.VIEWER and roles & {Role.VIEWER, Role.OPERATOR, Role.APPROVER}) or
            (route[2] is Role.OPERATOR and Role.OPERATOR in roles) or
            (route[2] is Role.APPROVER and {Role.OPERATOR, Role.APPROVER} <= roles)))
        # Prevent callers from passing a replacement identity, including via kwargs.
        if not allowed or 'scope' in kwargs:
            self._record(SecurityEventKind.DENIED, actor, project, operation)
            raise AccessDenied('Operation denied')
        self._record(SecurityEventKind.ADMITTED, actor, project, operation)
        service = getattr(self._use_cases, route[0], None)
        if service is None:
            self._record(SecurityEventKind.REJECTED, actor, project, operation)
            raise AccessDenied('Operation unavailable')
        try:
            return getattr(service, route[1])(Scope(actor, project), *args, **kwargs)
        except AuthorizationError:
            self._record(SecurityEventKind.REJECTED, actor, project, operation)
            raise
