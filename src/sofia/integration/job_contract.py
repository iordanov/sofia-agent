"""Experimental admission-only worker job contract. No execution or credentials.

The full binding is separately approved by a trusted local worker provisioner;
ordinary domain approval alone is NOT authority for a live job.
"""
from dataclasses import dataclass
from sofia.domain import (Action, ActionId, ActionKind, ActorId, ApprovalId, Digest,
    ProfilePayload, ProjectId, ResourceLimits, TaskId)
from sofia.application.dto import AuthorizedAction
from sofia.application.security.rules import ProfileRule, safe_argv
from sofia.adapters.outbound.development.manifest import canonical, encode_snapshot, decode_snapshot
from sofia.adapters.outbound.development.workspace import VirtualWorkspace
from .protocol import decode, fields, integer, text, ident, ProtocolError

MAX_INT = 2**63-1
LIMIT_NAMES = ('timeout_seconds','memory_mib','cpu_percent','output_bytes','max_processes','disk_bytes')
LIMIT_CEILINGS = (300,1024,100,1048576,64,1073741824)


def _digest(value):
    return Digest(text(value,64)).value


def _id(value, cls):
    return str(ident(value, cls))


def _limits(values):
    if type(values) is not list or len(values)!=6:
        raise ProtocolError('Invalid limits')
    return ResourceLimits(*(integer(v,1,ceiling) for v,ceiling in zip(values,LIMIT_CEILINGS)))


def toolchain_manifest(argv, rootfs, executable):
    """Descriptor, not proof of actual filesystem contents."""
    if not safe_argv(argv) or type(rootfs) is not Digest or type(executable) is not Digest:
        raise ProtocolError('Invalid toolchain')
    return canonical({'version':1,'argv':list(argv),'rootfs':rootfs.value,'executable':executable.value})


def sandbox_manifest(limits):
    if type(limits) is not ResourceLimits:
        raise ProtocolError('Invalid resource contract')
    return canonical({'version':1,'network':False,'host_secrets':False,'readonly_rootfs':True,
        'readonly_input':True,'private_work':True,'no_new_privs':True,
        'limits':[getattr(limits,k) for k in LIMIT_NAMES]})


@dataclass(frozen=True, slots=True)
class JobBinding:
    """Canonical immutable wire bytes; no mutable dictionaries retained."""
    raw: bytes

    def __post_init__(self):
        o=fields(decode(self.raw),('version','epoch','fence','actor','project','task','action',
            'kind','profile','profile_digest','dependencies','action_digest','policy','approval',
            'approval_record','expires','authorization','snapshot','revision','toolchain','sandbox','argv','limits'))
        if canonical(o)!=self.raw:
            raise ProtocolError('Noncanonical job')
        integer(o['version'],1,1)
        _id(o['epoch'], ProjectId); _id(o['actor'], ActorId)
        p=ident(o['project'],ProjectId); t=ident(o['task'],TaskId); a=ident(o['action'],ActionId)
        _id(o['approval'],ApprovalId)
        for k in ('profile_digest','action_digest','approval_record','authorization','snapshot','toolchain','sandbox'):
            _digest(o[k])
        integer(o['fence'],1,MAX_INT); integer(o['revision'],0,MAX_INT)
        integer(o['policy'],1,MAX_INT); integer(o['expires'],1,MAX_INT)
        kind=ActionKind(o['kind'])
        if kind not in (ActionKind.BUILD,ActionKind.TEST) or type(o['argv']) is not list:
            raise ProtocolError('Job kind denied')
        argv=tuple(o['argv']); profile=ProfileRule.command(kind,o['profile'],argv)
        if profile.digest.value!=o['profile_digest']:
            raise ProtocolError('Command profile mismatch')
        deps=o['dependencies']
        if type(deps) is not list or len(deps)>256 or deps!=sorted(deps):
            raise ProtocolError('Invalid dependency list')
        action=Action(a,t,p,kind,ProfilePayload(profile.profile,profile.digest),tuple(ident(d,ActionId) for d in deps))
        if action.digest.value!=o['action_digest']:
            raise ProtocolError('Action digest mismatch')
        limits=_limits(o['limits'])
        proof=Digest.canonical({'actor':o['actor'],'project':o['project'],'action':o['action_digest'],
            'policy':o['policy'],'approval':o['approval'],'limits':o['limits']})
        if proof.value!=o['authorization'] or Digest.of(sandbox_manifest(limits)).value!=o['sandbox']:
            raise ProtocolError('Authorization or sandbox mismatch')

    @classmethod
    def from_wire(cls, obj):
        if type(obj) is not dict:
            raise ProtocolError('Job object required')
        return cls(canonical(obj))

    @property
    def data(self):
        return decode(self.raw)

    @property
    def digest(self):
        return Digest.of(self.raw)


def verify_inputs(job, snapshot, toolchain, sandbox):
    """Verify exact staged bytes, not a live rootfs or actual kernel isolation."""
    if type(job) is not JobBinding or any(type(x) is not bytes for x in (snapshot,toolchain,sandbox)):
        raise ProtocolError('Invalid staged inputs')
    o=job.data
    if any(Digest.of(raw).value!=o[key] for key,raw in
            (('snapshot',snapshot),('toolchain',toolchain),('sandbox',sandbox))):
        raise ProtocolError('Input digest mismatch')
    files=decode_snapshot(snapshot)
    if sum(map(len,files.values()))>o['limits'][5]:
        raise ProtocolError('Input quota exceeded')
    tc=fields(decode(toolchain),('version','argv','rootfs','executable'))
    if type(tc['argv']) is not list or tc['argv']!=o['argv'] or toolchain_manifest(tuple(tc['argv']),Digest(tc['rootfs']),Digest(tc['executable']))!=toolchain:
        raise ProtocolError('Toolchain descriptor mismatch')
    if sandbox_manifest(_limits(o['limits']))!=sandbox:
        raise ProtocolError('Sandbox descriptor mismatch')


def bind_pending_job(workspace, spec, epoch, toolchain):
    """Trusted agent-side preparation only, under an existing project guard.

    Verify committed intent and consumed ordinary approval; no claim, no send.
    Additional whole-job approval is required at the worker. Caller must not
    integrate this into a live dispatcher without the later acceptance gates.
    """
    if type(workspace) is not VirtualWorkspace or type(spec) is not AuthorizedAction or spec.approval_id is None:
        raise ProtocolError('Strict pending job required')
    if spec.action.kind not in (ActionKind.BUILD,ActionKind.TEST):
        raise ProtocolError('Unsupported job')
    uow=workspace.uow
    with uow.transaction():
        project,argv=workspace.authorizer.verify_in_transaction(spec)
        fence=uow.require_project_guard(project.id)
        revision,snapshot=workspace.check_pin(spec)
        raw=encode_snapshot(workspace.snapshot(project.id,snapshot))
        approval=uow.approvals.get(spec.approval_id)
        record=Digest.canonical({'id':str(approval.id),'actor':str(approval.actor_id),
            'project':str(approval.project_id),'action':str(approval.action_id),
            'action_digest':approval.action_digest.value,'policy':approval.policy_version.value,
            'issued':approval.issued_at.isoformat(),'consumed':approval.consumed_at.isoformat(),
            'expires':approval.expires_at.isoformat(),'revoked':approval.revoked})
        limits=[getattr(spec.limits,k) for k in LIMIT_NAMES]
        sandbox=sandbox_manifest(spec.limits)
        obj={'version':1,'epoch':epoch,'fence':fence,'actor':str(spec.scope.actor),'project':str(project.id),
            'task':str(spec.action.task_id),'action':str(spec.action.id),'kind':spec.action.kind.value,
            'profile':spec.action.payload.profile,'profile_digest':spec.action.payload.definition_digest.value,
            'dependencies':sorted(map(str,spec.action.depends_on)),'action_digest':spec.action.digest.value,
            'policy':spec.policy_version.value,'approval':str(spec.approval_id),'approval_record':record.value,
            'expires':int(approval.expires_at.timestamp()),'authorization':spec.evidence.value,
            'snapshot':snapshot.value,'revision':revision,'toolchain':Digest.of(toolchain).value,
            'sandbox':Digest.of(sandbox).value,'argv':list(argv),'limits':limits}
        job=JobBinding.from_wire(obj)
        verify_inputs(job,raw,toolchain,sandbox)
        return job,raw,sandbox
