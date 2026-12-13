"""Synthetic-only VM protocol. No mount, process launch, or production authority.

The root guest administrator and external hypervisor owner are trusted. A ticket
is a local authorization record, not proof of a VM or a human signature.
"""
from contextlib import contextmanager, ExitStack
from dataclasses import dataclass
import os
import re
import struct
import socket
from sofia.domain import Digest
from sofia.adapters.outbound.development.manifest import canonical
from sofia.infrastructure.linux import fd_transport as transport
from sofia.infrastructure.linux.mount_inspection import REQUIRED_FLAGS
from sofia.infrastructure.linux.romfs_image import build_romfs
from sofia.infrastructure.linux.sealed_tree import seal_snapshot_files
from .mount_provisioner import MountPlan, ROLES, VM_ROOT
from .fd_handoff import packet, _expect, _verify, deadline
from .protocol import decode, fields, integer, nonce, ProtocolError


def _digest(value):
    if type(value) is not str or not re.fullmatch('[0-9a-f]{64}', value):
        raise ProtocolError('Exact digest required')
    return value


@dataclass(frozen=True, slots=True)
class VMTicket:
    raw: bytes

    def __post_init__(self):
        d = fields(decode(self.raw), ('version','vm','challenge','plan','sender_uid','seconds','synthetic_only','execution_enabled'))
        if (canonical(d)!=self.raw or type(d['version']) is not int or d['version']!=1 or
                d['synthetic_only'] is not True or d['execution_enabled'] is not False):
            raise ProtocolError('Synthetic VM ticket required')
        nonce(d['vm']); nonce(d['challenge']); _digest(d['plan'])
        integer(d['sender_uid'],1,2**32-2); integer(d['seconds'],1,120)

    @property
    def data(self):
        return decode(self.raw)

    @property
    def digest(self):
        return Digest.of(self.raw).value


@contextmanager
def fixtures():
    """Independent regeneration of the only images allowed at the root boundary."""
    with ExitStack() as stack:
        trees=tuple(stack.enter_context(seal_snapshot_files({'fixture.txt':('sofia-vm-'+role+'\n').encode(),
                    'nested/empty.txt':b''})) for role in ROLES)
        images=tuple(stack.enter_context(build_romfs(tree)) for tree in trees)
        mounts=[]
        for role,tree,image in zip(ROLES,trees,images):
            d=image.verify(tree)
            mounts.append({'role':role,'target':VM_ROOT+'/'+role,'sha256':d['sha256'],
                           'bytes':d['bytes'],'tree_manifest':tree.digest})
        # Synthetic identifiers explicitly not actual WorkerFenceService approvals.
        plan=MountPlan(canonical({'version':1,'job':Digest.of(b'sofia-synthetic-vm-job-v1').value,
            'review':Digest.of(canonical({'synthetic':True,'mounts':mounts})).value,
            'namespace':'distinct-recursively-private','format':'romfs','mount_flags':sorted(REQUIRED_FLAGS),
            'loop_flags':['read_only','autoclear'],'logical_sector_bytes':512,'mounts':mounts,
            'cleanup_order':list(reversed(ROLES)),'mount_performed':False,'execution_enabled':False}))
        yield plan,trees,images


def make_ticket(vm, challenge, plan, sender_uid, seconds):
    return VMTicket(canonical({'version':1,'vm':vm,'challenge':challenge,'plan':plan.digest.value,
                    'sender_uid':sender_uid,'seconds':seconds,'synthetic_only':True,'execution_enabled':False}))


def authenticate_vm(sock, ticket, *, receiver):
    """Separate explicitly root/nonroot VM channel. Never weaken normal IPC."""
    if type(ticket) is not VMTicket or type(receiver) is not bool:
        raise ProtocolError('Exact ticket and role required')
    uid=ticket.data['sender_uid']
    local,peer=(0,uid) if receiver else (uid,0)
    if os.getuid()!=local or os.geteuid()!=local:
        raise ProtocolError('Wrong VM channel identity')
    transport.prepare_socket(sock)
    sock.getpeername()
    cred=struct.unpack('=iII',sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
    if cred[0]<=0 or cred[1]!=peer or cred[2]==2**32-1:
        raise ProtocolError('Wrong VM peer identity')
    return cred


def _bound(ticket,plan):
    if type(ticket) is not VMTicket or type(plan) is not MountPlan or ticket.data['plan']!=plan.digest.value:
        raise ProtocolError('Ticket differs from synthetic plan')


def receive_images(sock, ticket, plan, trees, journal, provision):
    """Root guest adapter only: receive, verify, wait for release, then inspect.

    ``provision`` is trusted local code, never deserialized or remotely chosen.
    Caller owns gate, journal/lock and process isolation. No returned FDs.
    """
    with sock:
        _bound(ticket,plan)
        cred=authenticate_vm(sock,ticket,receiver=True)
        token=ticket.data['challenge']; end=deadline(ticket.data['seconds'])
        fds=()
        journal('PENDING')
        try:
            transport.send_packet(sock,packet('challenge',plan,token),(),end)
            raw,fds=transport.receive_packet(sock,cred,3,end)
            _expect(raw,'offer',plan,token)
            _verify(plan,fds,trees,end)
            journal('VERIFIED')
            transport.send_packet(sock,packet('accepted',plan,token),(),end)
            raw,_=transport.receive_packet(sock,cred,0,end)
            _expect(raw,'release',plan,token)
            transport.remaining(end)
            journal('MOUNTING')
            observation=provision(plan,fds,trees,end)
            transport.remaining(end)
            _observation(observation,plan)
        finally:
            transport.close_fds(fds)
        report=receipt(ticket,observation)
        journal('CLEANED',report)
        transport.send_packet(sock,packet('closed',plan,token),(),end)
        return report


def send_synthetic(sock,ticket):
    """One-shot synthetic nonroot sender; no worker ledger or execution grant."""
    with sock, fixtures() as (plan,trees,images), ExitStack() as stack:
        _bound(ticket,plan); cred=authenticate_vm(sock,ticket,receiver=False)
        end=deadline(ticket.data['seconds']); token=ticket.data['challenge']
        def read(kind):
            raw,_=transport.receive_packet(sock,cred,0,end);_expect(raw,kind,plan,token)
        read('challenge')
        fds=[]
        for spec,tree,image in zip(plan.specifications,trees,images):
            fd=image.duplicate_verified(tree,spec[1]);stack.callback(os.close,fd);fds.append(fd)
        transport.send_packet(sock,packet('offer',plan,token),tuple(fds),end)
        read('accepted');transport.send_packet(sock,packet('release',plan,token),(),end)
        read('closed')
        return {'status':'SYNTHETIC_GUEST_ACK','execution_enabled':False}


def _observation(o,plan):
    fields(o,('plan','namespace','mounts','namespace_cleanup_observed','loop_detach_observed','execution_enabled'))
    if (o['plan']!=plan.digest.value or o['namespace_cleanup_observed'] is not True or
            o['loop_detach_observed'] is not True or o['execution_enabled'] is not False or
            type(o['namespace']) is not list or len(o['namespace'])!=2 or
            type(o['mounts']) is not list or len(o['mounts'])!=3):
        raise ProtocolError('Exact cleanup observation required')
    for n in o['namespace']:integer(n,1,2**63-1)
    ids=set();devices=set()
    for row,spec in zip(o['mounts'],plan.specifications):
        fields(row,('target','id','device','sha256','manifest'))
        if (row['target'],row['sha256'],row['manifest'])!=(spec[0],spec[1],spec[3]) or type(row['device']) is not list or len(row['device'])!=2 or type(row['device'][0]) is not int or row['device'][0]!=7:
            raise ProtocolError('Mount evidence differs from plan')
        ids.add(integer(row['id'],1,2**63-1));devices.add((7,integer(row['device'][1],0,2**32-1)))
    if len(ids)!=3 or len(devices)!=3:raise ProtocolError('Duplicate mount evidence')


def receipt(ticket,observation):
    data={'version':1,'ticket':ticket.digest,'vm':ticket.data['vm'],'challenge':ticket.data['challenge'],
          'observation':observation,'status':'SYNTHETIC_VM_CLEANED','execution_enabled':False}
    return canonical(data)


def verify_receipt(raw,ticket,plan):
    _bound(ticket,plan)
    data=fields(decode(raw),('version','ticket','vm','challenge','observation','status','execution_enabled'))
    _observation(data['observation'],plan)
    if raw!=receipt(ticket,data['observation']):raise ProtocolError('Receipt mismatch')
    return Digest.of(raw).value


def external_disposition(ticket,plan,raw,*,elapsed_ms,guest_exit_code,vm_destroyed):
    """Pure host-controller decision; no hypervisor calls. Always discard guest.

    Host observations must come from an independently trusted controller, not
    the guest. The caller must enforce a monotonic deadline externally.
    """
    _bound(ticket,plan)
    integer(elapsed_ms,0,2**63-1)
    if type(vm_destroyed) is not bool:
        raise ProtocolError('Exact host observations required')
    if guest_exit_code is not None:
        integer(guest_exit_code,-255,255)
    good=False
    try:
        verify_receipt(raw,ticket,plan)
        good=elapsed_ms<=ticket.data['seconds']*1000 and guest_exit_code==0
    except (ValueError,TypeError):
        pass
    return {'status':'VM_EVIDENCE_ACCEPTABLE' if good and vm_destroyed else 'QUARANTINE_REQUIRED',
            'action':'NONE_VM_DISCARDED' if vm_destroyed else 'DISCARD_VM',
            'execution_enabled':False}
