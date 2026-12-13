"""Immutable application boundary records; not authentication credentials."""
from dataclasses import dataclass
from datetime import datetime
from sofia.domain import (ActorId, ProjectId, TaskId, ActionId, Action, ApprovalId,
                          Digest, PolicyVersion, ResourceLimits, ExecutionResult, Plan)
from sofia.domain.values import require, uint, utc

@dataclass(frozen=True, slots=True)
class Scope:
    actor: ActorId
    project: ProjectId
    def __post_init__(self):
        require(type(self.actor) is ActorId and type(self.project) is ProjectId, 'Invalid scope')

@dataclass(frozen=True, slots=True)
class AuditEvent:
    scope: Scope
    task: TaskId
    revision: int
    kind: str
    at: datetime
    action: ActionId | None = None
    evidence: Digest | None = None
    def __post_init__(self):
        require(type(self.scope) is Scope and type(self.task) is TaskId, 'Invalid audit scope')
        uint(self.revision, 'revision')
        require(self.kind in {'created','plan','accepted','started','review','approved','revoked','denied','intent','result','paused','resumed','replan','validating','completed','corrected','failed','cancelling','cancelled','reconciled','model_reserved','model_dispatched','model_settled','model_rejected','model_unknown','model_authorized','memory_appended'}, 'Invalid audit kind')
        object.__setattr__(self, 'at', utc(self.at))
        require(self.action is None or type(self.action) is ActionId, 'Invalid audit action')
        require(self.evidence is None or type(self.evidence) is Digest, 'Invalid audit evidence')

@dataclass(frozen=True, slots=True)
class AuthorizedAction:
    scope: Scope
    action: Action
    policy_version: PolicyVersion
    evidence: Digest
    limits: ResourceLimits
    approval_id: ApprovalId | None = None
    def __post_init__(self):
        require(type(self.scope) is Scope and type(self.action) is Action and self.scope.project == self.action.project_id, 'Invalid authorization scope')
        require(type(self.policy_version) is PolicyVersion and type(self.evidence) is Digest and type(self.limits) is ResourceLimits, 'Invalid authorization binding')
        require(self.approval_id is None or type(self.approval_id) is ApprovalId, 'Invalid approval ID')

@dataclass(frozen=True, slots=True)
class StopReport:
    stopped: bool
    evidence: Digest | None = None
    result: ExecutionResult | None = None
    def __post_init__(self):
        require(type(self.stopped) is bool, 'Invalid stop status')
        require(not self.stopped or type(self.evidence) is Digest, 'Stop evidence required')
        require(self.evidence is None or type(self.evidence) is Digest, 'Invalid stop evidence')
        require(self.result is None or type(self.result) is ExecutionResult, 'Invalid stop result')

@dataclass(frozen=True, slots=True)
class ModelReply:
    plan: Plan
    usage: int
    def __post_init__(self):
        require(type(self.plan) is Plan, 'Invalid proposal')
        uint(self.usage, 'model usage')
