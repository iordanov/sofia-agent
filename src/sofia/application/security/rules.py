"""Pure, immutable policy configuration. No OS, shell, network or file access.

Only trusted configuration may construct these rules. A model never supplies them.
"""
from dataclasses import dataclass
from enum import Enum
import re
from sofia.domain import (ActorId, ProjectId, PolicyVersion, RelativePath, Digest,
    Action, ActionKind, Project, Decision, ProfilePayload, PathPayload, Policy, ResourceLimits)


class Role(str, Enum):
    VIEWER = 'viewer'
    OPERATOR = 'operator'
    APPROVER = 'approver'


_PATH_KINDS = frozenset({ActionKind.READ_FILE, ActionKind.APPLY_PATCH, ActionKind.DELETE})
_COMMAND_KINDS = frozenset({ActionKind.BUILD, ActionKind.TEST})
_REVIEW = frozenset({ActionKind.APPLY_PATCH, ActionKind.DELETE, ActionKind.BUILD,
    ActionKind.TEST, ActionKind.GIT_COMMIT, ActionKind.RESTORE, ActionKind.MODEL_CONTEXT})
# Push is deliberately disabled in the MVP. No arbitrary command action exists.
_DISABLED = frozenset({ActionKind.GIT_PUSH})
_SENSITIVE = frozenset({'secrets', 'credentials', 'credential', 'private', 'tokens',
    'passwords', 'shadow', 'passwd', 'sudoers', 'id_rsa', 'id_ed25519', 'local.env',
    'credentials.json', 'config.local', 'netrc', 'known_hosts', 'authorized_keys'})
_SUFFIXES = ('.pem', '.key', '.p12', '.pfx', '.kdbx', '.sqlite', '.sqlite3', '.db', '.env')
_SEGMENT = re.compile(r'[A-Za-z0-9_-][A-Za-z0-9_.-]{0,254}\Z', re.ASCII)
_ARG = re.compile(r'[A-Za-z0-9_./=+,:@-]{1,512}\Z', re.ASCII)
_TOOL = re.compile(r'/usr/bin/[A-Za-z0-9_+.-]+\Z', re.ASCII)
# Narrow built-in tool categories plus an exact per-project argv allowlist.
# Even these tools may execute untrusted code; the worker must be isolated.
_BUILD_TOOLS = frozenset({'make','gmake','ninja','cmake','ctest','meson','pytest',
    'python','python3','cargo','go','javac','mvn','gradle','wla-z80','wlalink',
    'gcc','g++','clang','clang++'})


def _check(ok, message='Invalid security configuration'):
    if not ok:
        raise ValueError(message)


def safe_path(path: RelativePath) -> bool:
    """Lexical check only; a trusted filesystem adapter must still resolve securely."""
    if type(path) is not RelativePath:
        return False
    for part in path.value.split('/'):
        lower = part.lower()
        if (not _SEGMENT.fullmatch(part) or lower in _SENSITIVE or
                lower.startswith(('id_rsa', 'id_ed25519', 'config.local', 'secret.', 'token.', 'credential.')) or
                lower.endswith(_SUFFIXES)):
            return False
    return True


def safe_argv(argv: tuple[str, ...]) -> bool:
    """Narrow syntax for administrator-pinned argv; not a sandbox or tool safety proof."""
    if not (type(argv) is tuple and 1 <= len(argv) <= 64 and
            all(type(a) is str and _ARG.fullmatch(a) and '..' not in a.split('/') for a in argv) and
            _TOOL.fullmatch(argv[0])):
        return False
    tool = argv[0].rsplit('/', 1)[-1]
    if tool not in _BUILD_TOOLS:
        return False
    # No generic Python interpreter action: only the pinned pytest module route.
    return tool not in {'python', 'python3'} or argv[1:3] == ('-m', 'pytest')


@dataclass(frozen=True, slots=True)
class Membership:
    actor: ActorId
    roles: frozenset[Role]
    def __post_init__(self):
        _check(type(self.actor) is ActorId and type(self.roles) is frozenset and
               bool(self.roles) and all(type(r) is Role for r in self.roles))


@dataclass(frozen=True, slots=True)
class PathRule:
    prefix: RelativePath
    kinds: frozenset[ActionKind]
    def __post_init__(self):
        _check(safe_path(self.prefix) and type(self.kinds) is frozenset and bool(self.kinds) and
               all(type(k) is ActionKind for k in self.kinds) and self.kinds <= _PATH_KINDS)
    def permits(self, action: Action) -> bool:
        if action.kind not in self.kinds or not safe_path(action.payload.path):
            return False
        path, prefix = action.payload.path.value, self.prefix.value
        return path == prefix or path.startswith(prefix + '/')


@dataclass(frozen=True, slots=True)
class ProfileRule:
    kind: ActionKind
    profile: str
    digest: Digest
    argv: tuple[str, ...] = ()
    def __post_init__(self):
        _check(type(self.kind) is ActionKind and self.kind not in _PATH_KINDS | _DISABLED)
        # Reuse the canonical domain profile contract.
        ProfilePayload(self.profile, self.digest)
        if self.kind in _COMMAND_KINDS:
            _check(safe_argv(self.argv) and self.digest == self.command_digest(self.kind, self.profile, self.argv))
        else:
            _check(type(self.argv) is tuple and not self.argv)
    @staticmethod
    def command_digest(kind, profile, argv):
        return Digest.canonical({'kind': kind.value, 'profile': profile, 'argv': list(argv)})
    @classmethod
    def command(cls, kind, profile, argv):
        _check(type(kind) is ActionKind and kind in _COMMAND_KINDS and safe_argv(argv))
        return cls(kind, profile, cls.command_digest(kind, profile, argv), argv)
    def permits(self, action: Action) -> bool:
        return (action.kind is self.kind and type(action.payload) is ProfilePayload and
                action.payload.profile == self.profile and action.payload.definition_digest == self.digest)


@dataclass(frozen=True, slots=True)
class ProjectRules:
    project: ProjectId
    version: PolicyVersion
    members: tuple[Membership, ...]
    paths: tuple[PathRule, ...] = ()
    profiles: tuple[ProfileRule, ...] = ()
    commands: frozenset[tuple[str, ...]] = frozenset()
    max_limits: ResourceLimits = ResourceLimits(30, 128, 100)
    def __post_init__(self):
        _check(type(self.project) is ProjectId and type(self.version) is PolicyVersion and
               type(self.max_limits) is ResourceLimits)
        for seq, cls in ((self.members, Membership), (self.paths, PathRule), (self.profiles, ProfileRule)):
            _check(type(seq) is tuple and all(type(x) is cls for x in seq))
        _check(len({m.actor for m in self.members}) == len(self.members))
        _check(type(self.commands) is frozenset and all(safe_argv(a) for a in self.commands))
        _check(all(p.kind not in _COMMAND_KINDS or p.argv in self.commands for p in self.profiles))
        _check(len({(p.kind, p.profile, p.digest) for p in self.profiles}) == len(self.profiles))
    def roles(self, actor):
        return next((m.roles for m in self.members if m.actor == actor), frozenset())


@dataclass(frozen=True, slots=True)
class PolicyEngine:
    """Intersection of the domain policy, project membership, payload and version rules."""
    projects: tuple[ProjectRules, ...]
    def __post_init__(self):
        _check(type(self.projects) is tuple and all(type(p) is ProjectRules for p in self.projects))
        _check(len({p.project for p in self.projects}) == len(self.projects))
    def rules_for(self, project_id):
        return next((p for p in self.projects if p.project == project_id), None)
    def roles(self, actor, project_id):
        rules = self.rules_for(project_id)
        return rules.roles(actor) if rules and type(actor) is ActorId else frozenset()
    def access(self, actor, project):
        rules = self.rules_for(project.id) if type(project) is Project else None
        return bool(rules and rules.version == project.policy_version and self.roles(actor, project.id))
    def evaluate(self, policy, actor, project, action):
        if (type(policy) is not Policy or not self.access(actor, project) or
                Role.OPERATOR not in self.roles(actor, project.id) or type(action) is not Action or
                action.kind in _DISABLED):
            return Decision.DENY
        base = policy.evaluate(actor, project, action)
        if base not in (Decision.ALLOW, Decision.REVIEW):
            return Decision.DENY
        rules = self.rules_for(project.id)
        allowed = (any(r.permits(action) for r in rules.paths) if type(action.payload) is PathPayload
                   else any(r.permits(action) for r in rules.profiles))
        if not allowed:
            return Decision.DENY
        return Decision.REVIEW if base is Decision.REVIEW or action.kind in _REVIEW else Decision.ALLOW
    def permits_limits(self, project, limits):
        rules = self.rules_for(project.id) if type(project) is Project else None
        return (bool(rules) and rules.version == project.policy_version and type(limits) is ResourceLimits and
            all(getattr(limits, k) <= getattr(rules.max_limits, k) for k in
                ('timeout_seconds','memory_mib','cpu_percent','output_bytes','max_processes','disk_bytes')))
