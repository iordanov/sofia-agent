"""Trusted offline configuration, no client-controlled policy or live switches."""
from dataclasses import dataclass
from pathlib import Path
import os
import stat
from sofia.domain import (Project, ProjectId, ActorId, PolicyVersion, Policy, ActionKind,
                          Digest, RelativePath, ResourceLimits)
from sofia.application.security import PolicyEngine, ProjectRules, Membership, Role, PathRule, ProfileRule
from .protocol import decode, fields, integer, text, ident, ProtocolError, MAX_FRAME


@dataclass(frozen=True, slots=True)
class Configuration:
    service_uid: int
    socket_group: int
    state_dir: Path
    socket: Path
    peers: tuple
    projects: tuple
    policies: tuple
    engine: PolicyEngine


# No model context, real Git push, package or system dispatch in this composition.
OFFLINE_KINDS = frozenset({ActionKind.READ_FILE, ActionKind.APPLY_PATCH, ActionKind.DELETE,
    ActionKind.RESTORE, ActionKind.BUILD, ActionKind.TEST, ActionKind.GIT_COMMIT})


def absolute(value):
    p = Path(text(value, 4096))
    if not p.is_absolute() or value.startswith('//') or p == Path('/') or '..' in p.parts or str(p) != value or '\x00' in value:
        raise ProtocolError('Absolute canonical path required')
    return p


def sequence(value, maximum, minimum=0):
    if type(value) is not list or not minimum <= len(value) <= maximum:
        raise ProtocolError('Invalid list')
    return value


def enums(value, cls, allowed, maximum=32):
    items = sequence(value, maximum, 1)
    try:
        result = frozenset(cls(text(v, 40)) for v in items)
    except ValueError:
        raise ProtocolError('Unknown enum') from None
    if len(result) != len(items) or not result <= allowed:
        raise ProtocolError('Disallowed or duplicate enum')
    return result


def parse_config(raw):
    obj = fields(decode(raw), ('version','service_uid','socket_group','state_dir','socket','peers','projects'))
    integer(obj['version'], 1, 1)
    service_uid = integer(obj['service_uid'], 1, 2**31-1)
    group = integer(obj['socket_group'], 1, 2**31-1)
    peers = []
    for p in sequence(obj['peers'], 32, 1):
        fields(p, ('uid','actor'))
        uid = integer(p['uid'], 1, 2**31-1)
        if uid == service_uid:
            raise ProtocolError('Service UID cannot be a client')
        peers.append((uid, ident(p['actor'], ActorId)))
    if len({uid for uid,_ in peers}) != len(peers) or len({a for _,a in peers}) != len(peers):
        raise ProtocolError('Duplicate peer mapping')
    projects, policies, rules = [], [], []
    for p in sequence(obj['projects'], 32, 1):
        fields(p, ('id','root_id','policy_version','members','paths','profiles'))
        project = Project(ident(p['id'], ProjectId), text(p['root_id'],128), PolicyVersion(integer(p['policy_version'],1,2**31-1)))
        members, paths, profiles = [], [], []
        for m in sequence(p['members'],32,1):
            fields(m, ('actor','roles','allowed'))
            actor = ident(m['actor'], ActorId)
            if actor not in {a for _,a in peers}:
                raise ProtocolError('Unknown actor')
            roles = enums(m['roles'], Role, frozenset(Role))
            kinds = enums(m['allowed'], ActionKind, OFFLINE_KINDS)
            members.append(Membership(actor, roles))
            policies.append(Policy(project.id, project.policy_version, actor, kinds))
        for r in sequence(p['paths'], 64):
            fields(r, ('prefix','kinds'))
            paths.append(PathRule(RelativePath(text(r['prefix'],512)), enums(r['kinds'],ActionKind,
                frozenset({ActionKind.READ_FILE,ActionKind.APPLY_PATCH,ActionKind.DELETE}))))
        for r in sequence(p['profiles'],64):
            fields(r, ('kind','profile'), ('argv','digest'))
            kind = ActionKind(text(r['kind'],40))
            if kind not in OFFLINE_KINDS - {ActionKind.READ_FILE,ActionKind.APPLY_PATCH,ActionKind.DELETE}:
                raise ProtocolError('Disallowed profile')
            name = text(r['profile'],128)
            if kind in (ActionKind.BUILD,ActionKind.TEST):
                fields(r, ('kind','profile','argv'))
                profiles.append(ProfileRule.command(kind,name,tuple(text(x,512) for x in sequence(r['argv'],64,1))))
            else:
                fields(r, ('kind','profile','digest'))
                profiles.append(ProfileRule(kind,name,Digest(text(r['digest'],64))))
        projects.append(project)
        rules.append(ProjectRules(project.id,project.policy_version,tuple(members),tuple(paths),tuple(profiles),
            frozenset(r.argv for r in profiles if r.argv)))
    state, sock = absolute(obj['state_dir']), absolute(obj['socket'])
    if state == sock or state in sock.parents or sock in state.parents:
        raise ProtocolError('Separate state and IPC paths required')
    return Configuration(service_uid,group,state,sock,tuple(peers),tuple(projects),tuple(policies),PolicyEngine(tuple(rules)))


def trusted_ancestors(path):
    """Reject symlinked and untrusted writable ancestor directories.

    Root-owned sticky directories (e.g. /tmp) may contain private owned children.
    Same-UID processes and root remain trusted. No remote filesystem guarantees.
    """
    if path.resolve() != path:
        raise ProtocolError('Symlinked configuration path')
    for p in path.parents:
        s = p.lstat()
        if not stat.S_ISDIR(s.st_mode) or s.st_uid not in (0, os.geteuid()):
            raise ProtocolError('Untrusted parent directory')
        if s.st_mode & 0o022 and not (s.st_uid == 0 and s.st_mode & stat.S_ISVTX):
            raise ProtocolError('Writable parent directory')


def load_config(path):
    path = absolute(str(path))
    trusted_ancestors(path)
    fd = os.open(path, os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    try:
        s = os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1 or s.st_uid not in (0,os.geteuid()) or s.st_mode & 0o022:
            raise ProtocolError('Unsafe configuration file')
        with os.fdopen(fd, 'rb', closefd=False) as f:
            raw = f.read(MAX_FRAME+1)
        result = parse_config(raw)
        if os.getuid() != os.geteuid() or os.geteuid() != result.service_uid or os.geteuid() == 0:
            raise ProtocolError('Incorrect service identity')
        trusted_ancestors(result.state_dir)
        trusted_ancestors(result.socket)
        return result
    finally:
        os.close(fd)
