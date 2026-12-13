"""Immutable domain records and plan validation (no side effects)."""
from dataclasses import dataclass
from enum import Enum
import re
from .errors import InvalidPlan
from .values import (ProjectId, TaskId, ActionId, ActorId, RelativePath,
                     Digest, PolicyVersion, require, uint)


class ActionKind(str, Enum):
    READ_FILE = "read_file"
    APPLY_PATCH = "apply_patch"
    BUILD = "build"
    TEST = "test"
    GIT_COMMIT = "git_commit"
    RESTORE = "restore"
    DELETE = "delete"
    GIT_PUSH = "git_push"
    SYSTEM_STATUS = "system_status"
    PACKAGE_INSPECT = "package_inspect"
    MODEL_CONTEXT = "model_context"


class Outcome(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    SKIP = "skip"
    ERROR = "error"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class Project:
    id: ProjectId
    root_id: str
    policy_version: PolicyVersion

    def __post_init__(self):
        require(type(self.id) is ProjectId and type(self.policy_version) is PolicyVersion, "Invalid project identity")
        require(isinstance(self.root_id, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", self.root_id) is not None, "Registered root ID required")


@dataclass(frozen=True, slots=True)
class PathPayload:
    path: RelativePath
    expected_digest: Digest | None = None
    patch_digest: Digest | None = None

    def __post_init__(self):
        require(type(self.path) is RelativePath, "RelativePath required")
        require(all(x is None or type(x) is Digest for x in (self.expected_digest, self.patch_digest)), "Invalid content digest")

    def canonical(self):
        return {"path": self.path.value, "expected": self.expected_digest.value if self.expected_digest else None,
                "patch": self.patch_digest.value if self.patch_digest else None}


@dataclass(frozen=True, slots=True)
class ProfilePayload:
    """Registered profile or snapshot/target identifier; not shell arguments."""
    profile: str
    definition_digest: Digest
    def __post_init__(self):
        require(isinstance(self.profile, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", self.profile) is not None, "Registered profile ID required")
        require(type(self.definition_digest) is Digest, "Profile definition digest required")
    def canonical(self):
        return {"profile": self.profile, "definition": self.definition_digest.value}


@dataclass(frozen=True, slots=True)
class Action:
    id: ActionId
    task_id: TaskId
    project_id: ProjectId
    kind: ActionKind
    payload: PathPayload | ProfilePayload
    depends_on: tuple[ActionId, ...] = ()

    def __post_init__(self):
        require(type(self.id) is ActionId and type(self.task_id) is TaskId and type(self.project_id) is ProjectId, "Invalid action identity")
        require(type(self.kind) is ActionKind, "Unknown action kind")
        require(type(self.depends_on) is tuple and all(type(x) is ActionId for x in self.depends_on), "Invalid dependencies")
        require(len(set(self.depends_on)) == len(self.depends_on) and self.id not in self.depends_on, "Duplicate or self dependency")
        path_kind = self.kind in (ActionKind.READ_FILE, ActionKind.APPLY_PATCH, ActionKind.DELETE)
        require(type(self.payload) is (PathPayload if path_kind else ProfilePayload), "Wrong payload type")
        if path_kind:
            if self.kind in (ActionKind.APPLY_PATCH, ActionKind.DELETE):
                require(self.payload.expected_digest is not None, "Expected file digest required")
            require((self.payload.patch_digest is not None) == (self.kind is ActionKind.APPLY_PATCH), "Patch digest mismatch")

    @property
    def digest(self):
        return Digest.canonical({"id": str(self.id), "task": str(self.task_id), "project": str(self.project_id),
                                 "kind": self.kind.value, "payload": self.payload.canonical(),
                                 "dependencies": sorted(map(str, self.depends_on))})


@dataclass(frozen=True, slots=True)
class Plan:
    task_id: TaskId
    project_id: ProjectId
    revision: int
    actions: tuple[Action, ...]

    def __post_init__(self):
        uint(self.revision, "plan revision", 1)
        if type(self.task_id) is not TaskId or type(self.project_id) is not ProjectId or type(self.actions) is not tuple or not self.actions:
            raise InvalidPlan("Plan requires identities and actions")
        if any(type(a) is not Action or a.task_id != self.task_id or a.project_id != self.project_id for a in self.actions):
            raise InvalidPlan("Action outside plan scope")
        graph = {a.id: set(a.depends_on) for a in self.actions}
        if len(graph) != len(self.actions) or any(not deps <= graph.keys() for deps in graph.values()):
            raise InvalidPlan("Duplicate or missing action ID")
        # Iterative topological validation, independent of submitted order.
        remaining = dict(graph)
        while remaining:
            ready = {k for k, deps in remaining.items() if not deps}
            if not ready:
                raise InvalidPlan("Cyclic action graph")
            remaining = {k: deps - ready for k, deps in remaining.items() if k not in ready}

    @property
    def digest(self):
        return Digest.canonical({"task": str(self.task_id), "project": str(self.project_id), "revision": self.revision,
                                 "actions": [a.digest.value for a in self.actions]})


@dataclass(frozen=True, slots=True)
class Artifact:
    path: RelativePath
    digest: Digest
    size: int
    def __post_init__(self):
        require(type(self.path) is RelativePath and type(self.digest) is Digest, "Invalid artifact")
        uint(self.size, "artifact size")


@dataclass(frozen=True, slots=True)
class ExecutionResult:
    action_id: ActionId
    outcome: Outcome
    evidence: Digest | None = None
    exit_code: int | None = None
    artifacts: tuple[Artifact, ...] = ()

    def __post_init__(self):
        require(type(self.action_id) is ActionId and type(self.outcome) is Outcome, "Invalid execution result")
        require(self.evidence is None or type(self.evidence) is Digest, "Invalid evidence")
        require(self.exit_code is None or type(self.exit_code) is int, "Invalid exit code")
        require(type(self.artifacts) is tuple and all(type(a) is Artifact for a in self.artifacts), "Invalid artifacts")
        if self.outcome is Outcome.PASS:
            require(self.evidence is not None and self.exit_code in (None, 0), "Success requires observed evidence")
        if self.outcome in (Outcome.UNKNOWN, Outcome.SKIP):
            require(not self.artifacts, "Unobserved result cannot claim artifacts")


@dataclass(frozen=True, slots=True)
class ExecutionIntent:
    """Evidence of an authorization/intent record, not an execution credential."""
    action_id: ActionId
    action_digest: Digest
    authorization_evidence: Digest

    def __post_init__(self):
        require(type(self.action_id) is ActionId and type(self.action_digest) is Digest and type(self.authorization_evidence) is Digest, "Invalid intent")


class ActionState(str, Enum):
    PENDING = "pending"
    INTENT_RECORDED = "intent_recorded"
    OBSERVED = "observed"
    UNKNOWN = "unknown"


class KnowledgeClass(str, Enum):
    FACT = "fact"
    HYPOTHESIS = "hypothesis"


@dataclass(frozen=True, slots=True)
class MemoryEntry:
    project_id: ProjectId
    source_ref: Digest
    classification: KnowledgeClass
    revision: int
    content_digest: Digest
    # Raw memory text belongs in a protected adapter, not in this record.
    def __post_init__(self):
        require(type(self.project_id) is ProjectId and type(self.source_ref) is Digest and type(self.content_digest) is Digest and type(self.classification) is KnowledgeClass, "Invalid knowledge provenance")
        uint(self.revision, "memory revision", 1)
