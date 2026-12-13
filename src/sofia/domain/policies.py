"""Pure policy decisions; trusted identity, persistence and enforcement are external."""
from dataclasses import dataclass, replace
from datetime import datetime
from enum import Enum
from .entities import Action, ActionKind, Project
from .errors import ApprovalInvalid
from .values import (ActorId, ProjectId, ActionId, ApprovalId, Digest,
                     PolicyVersion, require, utc)


class Decision(str, Enum):
    ALLOW = "allow"
    REVIEW = "review"
    DENY = "deny"


_REVIEW = frozenset({ActionKind.DELETE, ActionKind.RESTORE, ActionKind.GIT_PUSH, ActionKind.MODEL_CONTEXT})


@dataclass(frozen=True, slots=True)
class Policy:
    project_id: ProjectId
    version: PolicyVersion
    actor_id: ActorId
    allowed: frozenset[ActionKind]
    review: frozenset[ActionKind] = frozenset()

    def __post_init__(self):
        require(type(self.project_id) is ProjectId and type(self.version) is PolicyVersion and type(self.actor_id) is ActorId, "Invalid policy binding")
        for kinds in (self.allowed, self.review):
            require(type(kinds) is frozenset and all(type(k) is ActionKind for k in kinds), "Invalid policy action set")
        require(self.review <= self.allowed, "Review must be within scope")

    def evaluate(self, actor: ActorId, project: Project, action: Action) -> Decision:
        if (type(actor) is not ActorId or actor != self.actor_id or type(project) is not Project or
                type(action) is not Action or project.id != self.project_id or
                action.project_id != project.id or project.policy_version != self.version or action.kind not in self.allowed):
            return Decision.DENY
        return Decision.REVIEW if action.kind in self.review or action.kind in _REVIEW else Decision.ALLOW


@dataclass(frozen=True, slots=True)
class Approval:
    id: ApprovalId
    actor_id: ActorId
    project_id: ProjectId
    action_id: ActionId
    action_digest: Digest
    policy_version: PolicyVersion
    issued_at: datetime
    expires_at: datetime
    consumed_at: datetime | None = None
    revoked: bool = False

    def __post_init__(self):
        for value, cls in ((self.id, ApprovalId), (self.actor_id, ActorId), (self.project_id, ProjectId),
                           (self.action_id, ActionId), (self.action_digest, Digest), (self.policy_version, PolicyVersion)):
            require(type(value) is cls, "Invalid approval binding")
        object.__setattr__(self, "issued_at", utc(self.issued_at))
        object.__setattr__(self, "expires_at", utc(self.expires_at))
        require(self.issued_at < self.expires_at and type(self.revoked) is bool, "Invalid approval lifetime")
        if self.consumed_at is not None:
            object.__setattr__(self, "consumed_at", utc(self.consumed_at))
            require(self.issued_at <= self.consumed_at < self.expires_at, "Invalid consumption time")

    def consume(self, actor: ActorId, project: Project, action: Action, now: datetime):
        now = utc(now)
        if (self.revoked or self.consumed_at is not None or not self.issued_at <= now < self.expires_at or
                actor != self.actor_id or project.id != self.project_id or action.project_id != project.id or
                action.id != self.action_id or action.digest != self.action_digest or project.policy_version != self.policy_version):
            raise ApprovalInvalid("Approval does not match or is unavailable")
        return replace(self, consumed_at=now)

    def revoke(self):
        return replace(self, revoked=True)
