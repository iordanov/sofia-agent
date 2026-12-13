"""Read-only cgroup-v2 observations and independent manager watchdog contract.

No cgroup creation, migration, kill writes, systemd RPC or subprocess. The future
trusted manager must provide invocation identity and time observations separately
from the guest/controller. A model decision is never an execution authorization.
"""
from dataclasses import dataclass
from contextlib import contextmanager
import os
import hashlib
import re
import stat
from .protocol import ProtocolError, integer, decode, fields
from sofia.adapters.outbound.development.manifest import canonical
from .vm_acceptance import VMContract
from sofia.infrastructure.linux.mount_inspection import mount_id, _mountinfo
from sofia.infrastructure.linux.filesystem import _open_beneath

MEMORY_MAX=2*1024**3
PIDS_MAX=128
CPU_QUOTA=200000
CPU_PERIOD=100000
STOP_SECONDS=5
LIMIT=4096


def manager_plan(c):
    """Dedicated transient *service* properties for later independent review.

    No ExecStart is provided. RuntimeMaxSec is separate from startup/stop time;
    an external owner still enforces the end-to-end monotonic deadline.
    """
    if type(c) is not VMContract:raise ProtocolError('Exact VM contract required')
    seconds=c.data['host_seconds']
    return {'unit':'sofia-vm-'+c.ticket.data['vm']+'.service','contract':c.digest,
            'Type':'exec','RuntimeMaxSec':seconds,'TimeoutStartSec':10,
            'TimeoutStopSec':STOP_SECONDS,'KillMode':'control-group','SendSIGKILL':True,
            'FinalKillSignal':'SIGKILL','Restart':'no','Delegate':False,
            'MemoryMax':MEMORY_MAX,'MemorySwapMax':0,'TasksMax':PIDS_MAX,
            'CPUQuota':'200%','CPUQuotaPeriodSec':'100ms',
            'User':'sofia-vm','Group':'sofia-vm',
            'Slice':'sofia_vm_'+c.ticket.data['vm']+'.slice',
            'slice_limits':{'MemoryMax':MEMORY_MAX,'MemorySwapMax':0,'TasksMax':PIDS_MAX,
                            'CPUQuota':'200%','CPUQuotaPeriodSec':'100ms'},
            'OOMPolicy':'kill','NoNewPrivileges':True,'ProtectControlGroups':True,
            'PrivateNetwork':True,'execution_enabled':False,'live_enabled':False}


def _manager_id(value):
    if type(value) is not str or re.fullmatch('[0-9a-f]{32}',value) is None or value=='0'*32:
        raise ProtocolError('Invalid manager identity')
    return value


def _identity(fd):
    s=os.fstat(fd);mid=mount_id(fd);r=_mountinfo().get(mid)
    if not stat.S_ISDIR(s.st_mode) or r is None or r.fstype!='cgroup2' or r.device!=(os.major(s.st_dev),os.minor(s.st_dev)):
        raise ProtocolError('Real cgroup-v2 directory required')
    return (s.st_dev,s.st_ino,mid)



def unified_path(raw):
    """Only a canonical unified self-cgroup path from the kernel procfs file."""
    if type(raw) is not bytes or not 0<len(raw)<=LIMIT or not raw.endswith(b'\n'):
        raise ProtocolError('Invalid unified cgroup membership')
    rows=[line[3:] for line in raw.splitlines() if line.startswith(b'0::')]
    if len(rows)!=1:raise ProtocolError('Unified cgroup membership required')
    path=rows[0]
    if path==b'/':return None
    if not path.startswith(b'/') or not all(p not in (b'.',b'..') and re.fullmatch(rb'[A-Za-z0-9_@.\\:()+-]+',p) for p in path[1:].split(b'/')):
        raise ProtocolError('Noncanonical unified cgroup path')
    return path[1:].decode('ascii')


@contextmanager
def current_group(root_fd):
    """Read-only inspection of caller membership; NEVER a VM watchdog binding.

    This is only a local diagnostic, including on a regular systemd user slice.
    A later external owner must use the exact manager-issued VM service path.
    """
    _identity(root_fd)
    with open('/proc/self/cgroup','rb') as f:raw=f.read(LIMIT+1)
    path=unified_path(raw)
    fd=os.dup(root_fd) if path is None else _open_beneath(root_fd,path)
    try:
        _identity(fd)
        with open('/proc/self/cgroup','rb') as f:
            if f.read(LIMIT+1)!=raw:raise ProtocolError('Cgroup membership changed')
        yield fd
    finally:os.close(fd)


def _read(fd,name):
    # Fixed allowlist only; never cgroup.kill or any write access.
    if name not in ('cgroup.events','cgroup.type','memory.max','memory.swap.max','pids.max','cpu.max','cgroup.procs'):
        raise ProtocolError('Unregistered cgroup observation')
    child=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
    try:
        if not stat.S_ISREG(os.fstat(child).st_mode) or mount_id(child)!=mount_id(fd):
            raise ProtocolError('Foreign cgroup observation')
        raw=os.read(child,LIMIT+1)
        if len(raw)>LIMIT or raw and not raw.endswith(b'\n'):
            raise ProtocolError('Incomplete cgroup observation')
        return raw
    finally:os.close(child)


def _uint(raw):
    if type(raw) is not bytes or re.fullmatch(rb'0|[1-9][0-9]{0,19}',raw) is None:
        raise ProtocolError('Invalid cgroup number')
    n=int(raw)
    if n>=2**63:raise ProtocolError('Cgroup number overflow')
    return n


def events(raw):
    if type(raw) is not bytes or not 0<len(raw)<=LIMIT or not raw.endswith(b'\n'):
        raise ProtocolError('Invalid cgroup events')
    out={}
    for line in raw[:-1].split(b'\n'):
        p=line.split(b' ')
        if len(p)!=2 or re.fullmatch(rb'[a-z_]+',p[0]) is None or p[0] in out:
            raise ProtocolError('Invalid cgroup event fields')
        out[p[0]]=_uint(p[1])
    if out.get(b'populated') not in (0,1) or out.get(b'frozen') not in (0,1):
        raise ProtocolError('Required cgroup event absent')
    return bool(out[b'populated']),bool(out[b'frozen'])


def _number(raw):
    if raw==b'max\n':return None
    if not raw.endswith(b'\n'):raise ProtocolError('Invalid cgroup limit')
    return _uint(raw[:-1])


def _cpu(raw):
    if not raw.endswith(b'\n'):raise ProtocolError('Invalid CPU limit')
    parts=raw[:-1].split(b' ')
    if len(parts)!=2:raise ProtocolError('Invalid CPU limit')
    quota=None if parts[0]==b'max' else _uint(parts[0]);period=_uint(parts[1])
    if not 1000<=period<=1000000 or quota is not None and quota<1000:raise ProtocolError('Invalid CPU period/quota')
    return quota,period


@dataclass(frozen=True,slots=True)
class GroupObservation:
    identity:tuple[int,int,int]
    populated:bool
    frozen:bool
    pids:tuple[int,...]
    memory:int|None
    swap:int|None
    tasks:int|None
    cpu:tuple[int|None,int]

    def __post_init__(self):
        if type(self.identity) is not tuple or len(self.identity)!=3:
            raise ProtocolError('Exact cgroup identity required')
        for n in self.identity:integer(n,0,2**63-1)
        if not self.identity[1] or not self.identity[2] or type(self.populated) is not bool or type(self.frozen) is not bool:
            raise ProtocolError('Invalid cgroup observation')
        if type(self.pids) is not tuple or len(self.pids)>LIMIT:
            raise ProtocolError('Invalid PID observation')
        for n in self.pids:integer(n,1,2**31-1)
        if tuple(sorted(set(self.pids)))!=self.pids:raise ProtocolError('Noncanonical PID list')
        if self.pids and not self.populated:raise ProtocolError('Inconsistent population')
        for n in (self.memory,self.swap,self.tasks):
            if n is not None:integer(n,0,2**63-1)
        if type(self.cpu) is not tuple or len(self.cpu)!=2:raise ProtocolError('Invalid CPU limit')
        if self.cpu[0] is not None:integer(self.cpu[0],1000,2**63-1)
        integer(self.cpu[1],1000,1000000)

    def limits_ok(self):
        return (self.memory==MEMORY_MAX and self.swap==0 and self.tasks==PIDS_MAX and self.cpu==(CPU_QUOTA,CPU_PERIOD))


def observe(fd):
    """Snapshot of a pinned group, not a lease; never reads other groups by PID."""
    ident=_identity(fd)
    before=events(_read(fd,'cgroup.events'))
    if _read(fd,'cgroup.type')!=b'domain\n':raise ProtocolError('Non-domain cgroup refused')
    raw=_read(fd,'cgroup.procs')
    if raw and not raw.endswith(b'\n'):raise ProtocolError('Truncated PID list')
    pids=tuple(sorted(set(_uint(line) for line in raw.splitlines())))
    memory=_number(_read(fd,'memory.max'));swap=_number(_read(fd,'memory.swap.max'))
    tasks=_number(_read(fd,'pids.max'));cpu=_cpu(_read(fd,'cpu.max'))
    after=events(_read(fd,'cgroup.events'))
    if before!=after or ident!=_identity(fd):raise ProtocolError('Cgroup changed during observation')
    return GroupObservation(ident,*after,pids,memory,swap,tasks,cpu)


@dataclass(frozen=True,slots=True)
class WatchBinding:
    """Expected external manager identities from a separately trusted owner."""
    contract:VMContract
    boot_id:str
    invocation_id:str
    group:tuple[int,int,int]
    started_ns:int

    def __post_init__(self):
        if type(self.contract) is not VMContract:raise ProtocolError('Exact VM contract required')
        for s in (self.boot_id,self.invocation_id):_manager_id(s)
        if type(self.group) is not tuple or len(self.group)!=3:raise ProtocolError('Invalid cgroup binding')
        for n in self.group:integer(n,0,2**63-1)
        if not self.group[1] or not self.group[2]:raise ProtocolError('Invalid cgroup binding')
        integer(self.started_ns,0,2**63-1-600*10**9)


def watchdog(binding, group, *, boot_id, invocation_id, now_ns, state, controller_alive, manager_stop_confirmed):
    """Pure independent-owner decision; never invokes systemd or writes kill.

    EMPTY_EVIDENCE is only a simulated containment observation, not actual VM
    destruction or a guest acceptance. Missing/recreated groups quarantine.
    """
    if type(binding) is not WatchBinding:raise ProtocolError('Exact watchdog binding required')
    integer(now_ns,0,2**63-1)
    if type(controller_alive) is not bool or type(manager_stop_confirmed) is not bool or state not in ('activating','active','deactivating','inactive','failed'):
        raise ProtocolError('Invalid manager observation')
    action='QUARANTINE_REQUIRED'
    if (boot_id==binding.boot_id and invocation_id==binding.invocation_id and now_ns>=binding.started_ns and
            type(group) is GroupObservation and group.identity==binding.group):
        deadline=binding.started_ns+binding.contract.data['host_seconds']*10**9
        if now_ns>=deadline or not controller_alive or state=='failed' or not group.limits_ok() or group.frozen:
            action='REQUEST_MANAGER_STOP' if group.populated else 'QUARANTINE_REQUIRED'
        elif state=='inactive' and manager_stop_confirmed and not group.populated and not group.pids:
            action='EMPTY_EVIDENCE_ONLY'
        elif state in ('activating','active') and not manager_stop_confirmed and group.populated:
            action='MONITOR'
        elif group.populated and (state in ('deactivating','inactive') or manager_stop_confirmed):
            action='REQUEST_MANAGER_STOP'
    return {'action':action,'contract':binding.contract.digest,'vm_destruction_verified':False,
            'live_enabled':False,'execution_enabled':False}


@dataclass(frozen=True,slots=True)
class WatchClaim:
    """Durable independent owner claim, before any future manager activation."""
    contract:VMContract
    boot_id:str
    started_ns:int

    def __post_init__(self):
        if type(self.contract) is not VMContract:raise ProtocolError('Exact VM contract required')
        _manager_id(self.boot_id)
        integer(self.started_ns,0,2**63-1-600*10**9)

    @property
    def data(self):
        return {'version':1,'contract':self.contract.digest,'vm':self.contract.ticket.data['vm'],
                'boot_id':self.boot_id,'started_ns':self.started_ns,
                'execution_enabled':False,'live_enabled':False}

    @property
    def digest(self):return hashlib.sha256(canonical(self.data)).hexdigest()


def _watch_directory(directory):
    s=os.fstat(directory)
    if (os.getuid()!=os.geteuid() or os.geteuid()==0 or not stat.S_ISDIR(s.st_mode) or
            s.st_uid!=os.geteuid() or stat.S_IMODE(s.st_mode)!=0o700):
        raise ProtocolError('Private independent nonroot watch directory required')


def _watch_name(claim,suffix):
    if type(claim) is not WatchClaim or suffix not in ('claim','binding'):raise ProtocolError('Exact watch record required')
    return 'watch-'+claim.contract.ticket.data['vm']+'.'+suffix


def _write_record(directory,name,data):
    _watch_directory(directory)
    raw=canonical(data)
    if not 0<len(raw)<=LIMIT:raise ProtocolError('Watch record limit')
    fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=directory)
    try:
        os.fchmod(fd,0o600)
        if os.write(fd,raw)!=len(raw):raise OSError('Incomplete watch record')
        os.fsync(fd);os.fsync(directory)
    finally:os.close(fd)


def _read_record(directory,name):
    _watch_directory(directory)
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=directory)
    try:
        s=os.fstat(fd)
        if (not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_uid!=os.geteuid() or
                stat.S_IMODE(s.st_mode)!=0o600 or not 0<s.st_size<=LIMIT):
            raise ProtocolError('Unsafe watch record')
        raw=os.pread(fd,LIMIT+1,0);a=os.fstat(fd)
        if len(raw)!=s.st_size or (s.st_size,s.st_ctime_ns,s.st_mtime_ns)!=(a.st_size,a.st_ctime_ns,a.st_mtime_ns):
            raise ProtocolError('Watch record changed')
        return raw
    finally:os.close(fd)


def record_claim(directory,claim):
    """Exclusive fsync claim; no restart, overwrite, or automatic reactivation."""
    _write_record(directory,_watch_name(claim,'claim'),claim.data)
    return claim.digest


def _binding_data(claim,binding):
    if (type(binding) is not WatchBinding or binding.contract.raw!=claim.contract.raw or
            binding.boot_id!=claim.boot_id or binding.started_ns!=claim.started_ns):
        raise ProtocolError('Watch claim/binding mismatch')
    return {'version':1,'claim':claim.digest,'invocation_id':binding.invocation_id,'group':list(binding.group),
            'execution_enabled':False,'live_enabled':False}


def record_binding(directory,claim,binding):
    """Bind retained parent cgroup and service InvocationID once, before exec.

    Manager authentication, separate observer account and pre-exec gating are
    deployment prerequisites; the record itself does not establish them.
    """
    if _read_record(directory,_watch_name(claim,'claim'))!=canonical(claim.data):
        raise ProtocolError('Watch claim mismatch')
    data=_binding_data(claim,binding)
    _write_record(directory,_watch_name(claim,'binding'),data)
    return hashlib.sha256(canonical(data)).hexdigest()


def inspect_watch(directory,claim,*,expected_binding_digest=None):
    """Historical recovery only; absent, changed or partial evidence quarantines.

    The independently retained binding digest is mandatory for recognition.
    The record cannot authorize a stop, VM launch, or successful acceptance.
    Trusted owner/manager and protection against full rollback are external.
    """
    failure={'status':'QUARANTINE_REQUIRED','execution_enabled':False,'live_enabled':False}
    try:
        if _read_record(directory,_watch_name(claim,'claim'))!=canonical(claim.data):return failure
        raw=_read_record(directory,_watch_name(claim,'binding'))
        d=fields(decode(raw),('version','claim','invocation_id','group','execution_enabled','live_enabled'))
        if type(d['group']) is not list:return failure
        b=WatchBinding(claim.contract,claim.boot_id,d['invocation_id'],tuple(d['group']),claim.started_ns)
        if raw!=canonical(_binding_data(claim,b)) or hashlib.sha256(raw).hexdigest()!=expected_binding_digest:return failure
        return {'status':'HISTORICAL_WATCH_BINDING','claim':claim.digest,'binding_sha256':hashlib.sha256(raw).hexdigest(),
                'execution_enabled':False,'live_enabled':False}
    except (OSError,ValueError,TypeError,KeyError):return failure
