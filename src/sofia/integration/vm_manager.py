"""Independent manager observation and authenticated *offline* pre-exec barrier.

The read adapter consumes a trusted local systemd property reader. No D-Bus
activation, systemctl start/stop, cgroup writes or process exec are implemented.
A real systemd transport must authenticate PID 1 and pin cgroup FDs; the typed
observations here are not proof that the supplied reader did either.
"""
from dataclasses import dataclass
import hashlib
import secrets
import time
from . import vm_cgroup as cg
from .protocol import ProtocolError, fields, integer, decode, nonce
from .vm_acceptance import VMContract
from sofia.adapters.outbound.development.manifest import canonical
from sofia.infrastructure.linux import fd_transport as transport

LIVE_MANAGER_ENABLED = False


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _group(g):
    if type(g) is not cg.GroupObservation:
        raise ProtocolError('Exact pinned group observation required')
    return {'identity':list(g.identity),'populated':g.populated,'frozen':g.frozen,
            'pids':list(g.pids),'memory':g.memory,'swap':g.swap,'tasks':g.tasks,'cpu':list(g.cpu)}


def _expected_properties(c):
    plan=cg.manager_plan(c)
    # Normalized property values, not the human-formatted systemctl output.
    return {k:v for k,v in plan.items() if k not in ('unit','contract','slice_limits','live_enabled','execution_enabled')}


@dataclass(frozen=True, slots=True)
class ManagerSnapshot:
    raw: bytes

    def __post_init__(self):
        d=fields(decode(self.raw),('version','unit','slice','contract','boot_id','invocation_id',
            'state','main_pid','service_path','slice_path','properties','slice_limits'))
        if canonical(d)!=self.raw or type(d['version']) is not int or d['version']!=1:
            raise ProtocolError('Canonical manager snapshot required')
        for k in ('boot_id','invocation_id'):cg._manager_id(d[k])
        if d['state'] not in ('activating','active','deactivating','inactive','failed'):
            raise ProtocolError('Invalid manager state')
        integer(d['main_pid'],0,2**31-1)
        for k in ('unit','slice','contract','service_path','slice_path'):
            if type(d[k]) is not str or not d[k].isascii() or not 1<=len(d[k])<=512:
                raise ProtocolError('Invalid manager snapshot field')
        if type(d['properties']) is not dict or type(d['slice_limits']) is not dict:
            raise ProtocolError('Invalid normalized properties')

    @property
    def data(self):return decode(self.raw)

    @property
    def digest(self):return _sha(self.raw)


def check_snapshot(c, snapshot):
    if type(c) is not VMContract or type(snapshot) is not ManagerSnapshot:
        raise ProtocolError('Exact manager contract and snapshot required')
    d=snapshot.data; plan=cg.manager_plan(c)
    parent='/'+plan['Slice']; service=parent+'/'+plan['unit']
    if (d['unit']!=plan['unit'] or d['slice']!=plan['Slice'] or d['contract']!=c.digest or
            d['slice_path']!=parent or d['service_path']!=service or
            canonical(d['properties'])!=canonical(_expected_properties(c)) or
            canonical(d['slice_limits'])!=canonical(plan['slice_limits'])):
        raise ProtocolError('Manager properties or cgroup path mismatch')
    return d


class SystemdReadAdapter:
    """Fixed-unit read-only adapter for an independently trusted reader.

    reader(unit, slice) -> canonical bytes of normalized observations. No
    arbitrary service names, ExecStart, property mutation or activation API.
    Real D-Bus mapping/authentication is an outstanding deployment gate.
    """
    def __init__(self, reader):
        if not callable(reader):raise ProtocolError('Trusted property reader required')
        self._reader=reader

    def observe(self,c):
        plan=cg.manager_plan(c)
        result=ManagerSnapshot(self._reader(plan['unit'],plan['Slice']))
        check_snapshot(c,result)
        return result


def barrier(claim,binding,snapshot,parent,service,*,pid,now_ns):
    """Validate the paused pre-exec observation. Type=exec may already be active. Never returns an exec grant."""
    if type(claim) is not cg.WatchClaim or type(binding) is not cg.WatchBinding:
        raise ProtocolError('Expected independent claim and binding')
    cg._binding_data(claim,binding)
    d=check_snapshot(claim.contract,snapshot)
    integer(pid,1,2**31-1);integer(now_ns,0,2**63-1)
    if (d['boot_id']!=binding.boot_id or d['invocation_id']!=binding.invocation_id or
            d['state'] not in ('activating','active') or d['main_pid']!=pid or
            not claim.started_ns<=now_ns<claim.started_ns+claim.contract.data['host_seconds']*10**9):
        raise ProtocolError('Pre-exec identity or deadline mismatch')
    p=_group(parent);s=_group(service)
    if (parent.identity!=binding.group or parent.identity==service.identity or
            parent.identity[0]!=service.identity[0] or parent.identity[2]!=service.identity[2] or
            not parent.limits_ok() or not service.limits_ok() or parent.frozen or service.frozen or
            not parent.populated or not service.populated or parent.pids or service.pids!=(pid,)):
        raise ProtocolError('Pre-exec cgroup mismatch')
    return {'version':1,'claim':claim.digest,'snapshot':snapshot.digest,'pid':pid,
            'parent':p,'service':s,'observed_ns':now_ns,'status':'OFFLINE_BARRIER_VERIFIED',
            'live_enabled':False,'execution_enabled':False}


def record_barrier(directory,claim,binding,snapshot,parent,service,*,pid,now_ns,expected_binding_digest):
    """One-shot evidence after durable independent binding, never replayable."""
    history=cg.inspect_watch(directory,claim,expected_binding_digest=expected_binding_digest)
    expected=_sha(canonical(cg._binding_data(claim,binding)))
    if history['status']!='HISTORICAL_WATCH_BINDING' or expected!=expected_binding_digest:
        raise ProtocolError('Missing independently expected binding')
    result=barrier(claim,binding,snapshot,parent,service,pid=pid,now_ns=now_ns)
    cg._write_record(directory,'watch-'+claim.contract.ticket.data['vm']+'.barrier',result)
    return result


def _challenge(claim,binding,challenge):
    if type(claim) is not cg.WatchClaim or type(binding) is not cg.WatchBinding:
        raise ProtocolError('Exact independent watch binding required')
    return {'version':1,'claim':claim.digest,'binding':_sha(canonical(cg._binding_data(claim,binding))),
            'challenge':nonce(challenge),'operation':'OFFLINE_BARRIER_CHECK'}


def _response(request, evidence):
    if type(evidence) is not dict or evidence.get('claim')!=request['claim'] or evidence.get('status')!='OFFLINE_BARRIER_VERIFIED' or evidence.get('live_enabled') is not False or evidence.get('execution_enabled') is not False:
        raise ProtocolError('Offline barrier evidence required')
    return {'version':1,'request':_sha(canonical(request)),'evidence':_sha(canonical(evidence)),
            'status':'OFFLINE_BARRIER_ONLY','live_enabled':False,'execution_enabled':False}


def check_peer(sock,peer_uid,claim,binding,expected_evidence,*,seconds=5):
    """Inert launcher checks independent observer via kernel per-packet credentials.

    No launch occurs on success. A separately trusted expected evidence digest
    is necessary; credentials alone do not prove a systemd observation.
    """
    integer(seconds,1,30); cred=transport.authenticate(sock,peer_uid)
    deadline=time.monotonic()+seconds
    req=_challenge(claim,binding,secrets.token_hex(16))
    transport.send_packet(sock,canonical(req),(),deadline)
    raw,_=transport.receive_packet(sock,cred,0,deadline)
    if raw!=canonical(_response(req,expected_evidence)):
        raise ProtocolError('Authenticated barrier reply mismatch')
    return {'status':'OFFLINE_BARRIER_ONLY','live_enabled':False,'execution_enabled':False}


def answer_peer(sock,peer_uid,claim,binding,evidence,*,seconds=5):
    """One connected offline exchange; the caller owns the persisted evidence."""
    integer(seconds,1,30);cred=transport.authenticate(sock,peer_uid)
    deadline=time.monotonic()+seconds
    raw,_=transport.receive_packet(sock,cred,0,deadline)
    req=fields(decode(raw),('version','claim','binding','challenge','operation'))
    if raw!=canonical(_challenge(claim,binding,req['challenge'])):
        raise ProtocolError('Barrier challenge mismatch')
    transport.send_packet(sock,canonical(_response(req,evidence)),(),deadline)
    return {'status':'OFFLINE_BARRIER_ONLY','live_enabled':False,'execution_enabled':False}


def activate(*args,**kwargs):
    raise ProtocolError('Live manager activation disabled')


def review_watchdog(directory,claim,binding,snapshot,parent,service,*,expected_barrier_digest,now_ns,controller_alive,manager_stop_confirmed):
    """Independent owner's read-only decision over the exact persisted barrier.

    This is not a stop implementation or a cleanup certificate. Unknown or
    recreated identities quarantine; no arbitrary cgroup path is acted on.
    """
    failure={'action':'QUARANTINE_REQUIRED','contract':claim.contract.digest,'vm_destruction_verified':False,
             'live_enabled':False,'execution_enabled':False}
    try:
        cg._binding_data(claim,binding)
        raw=cg._read_record(directory,'watch-'+claim.contract.ticket.data['vm']+'.barrier')
        evidence=decode(raw)
        if (raw!=canonical(evidence) or _sha(raw)!=expected_barrier_digest or
                evidence['claim']!=claim.digest or evidence['status']!='OFFLINE_BARRIER_VERIFIED' or
                evidence['live_enabled'] is not False or evidence['execution_enabled'] is not False or
                evidence['parent']['identity']!=list(binding.group) or
                type(service) is not cg.GroupObservation or evidence['service']['identity']!=list(service.identity)):
            return failure
        d=check_snapshot(claim.contract,snapshot)
        decision=cg.watchdog(binding,parent,boot_id=d['boot_id'],invocation_id=d['invocation_id'],now_ns=now_ns,
            state=d['state'],controller_alive=controller_alive,manager_stop_confirmed=manager_stop_confirmed)
        if decision['action']=='MONITOR' and (not service.limits_ok() or service.frozen or not service.populated or d['main_pid'] not in service.pids):
            decision['action']='REQUEST_MANAGER_STOP'
        if decision['action']=='EMPTY_EVIDENCE_ONLY' and (service.populated or service.pids):
            return failure
        return decision
    except (ValueError,OSError,TypeError,KeyError):return failure
