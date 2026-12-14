"""Read-only system-bus reader for an existing systemd unit; no unit activation.

The host root, bus daemon and fixed /usr/bin/busctl installation are trusted.
No claim is made about a compromised root or bus. There is no write API.
"""
import os
import re
import stat
import subprocess
import time
from .protocol import ProtocolError, decode, fields
from .vm_manager import ManagerSnapshot, check_snapshot
from .vm_cgroup import manager_plan, _manager_id
from sofia.adapters.outbound.development.manifest import canonical

BUS='/run/dbus/system_bus_socket'
BUSCTL='/usr/bin/busctl'
NAME='org.freedesktop.systemd1'
MANAGER='/org/freedesktop/systemd1'
DBUS='org.freedesktop.DBus'
DBUS_PATH='/org/freedesktop/DBus'
UNIT=NAME+'.Unit';SERVICE=NAME+'.Service';SLICE=NAME+'.Slice'
# Fixed normalized property -> (D-Bus name, signature, expected raw value).
LIMITS={'MemoryMax':('MemoryMax','t',2147483648),'MemorySwapMax':('MemorySwapMax','t',0),
        'TasksMax':('TasksMax','t',128),'CPUQuota':('CPUQuotaPerSecUSec','t',2000000),
        'CPUQuotaPeriodSec':('CPUQuotaPeriodUSec','t',100000)}
SERVICE_VALUES={'Type':('Type','s','exec'),'TimeoutStartSec':('TimeoutStartUSec','t',10000000),
    'TimeoutStopSec':('TimeoutStopUSec','t',5000000),'KillMode':('KillMode','s','control-group'),
    'SendSIGKILL':('SendSIGKILL','b',True),'FinalKillSignal':('FinalKillSignal','i',9),
    'Restart':('Restart','s','no'),'Delegate':('Delegate','b',False),'User':('User','s','sofia-vm'),
    'Group':('Group','s','sofia-vm'),'OOMPolicy':('OOMPolicy','s','kill'),
    'NoNewPrivileges':('NoNewPrivileges','b',True),'ProtectControlGroups':('ProtectControlGroups','b',True),
    'PrivateNetwork':('PrivateNetwork','b',True)}


def _wire(raw,signature,*,method):
    obj=fields(decode(raw),('type','data'))
    if obj['type']!=signature:raise ProtocolError('Unexpected D-Bus signature')
    data=obj['data']
    # busctl method replies are sequences; property replies are individual values.
    if method:
        if type(data) is not list or len(data)!=1:raise ProtocolError('Unexpected D-Bus method arity')
        data=data[0]
    if signature in ('s','o') and (type(data) is not str or not data.isascii() or not 1<=len(data)<=512):
        raise ProtocolError('Invalid D-Bus text')
    if signature in ('u','t','i') and (type(data) is not int or data<0):raise ProtocolError('Invalid D-Bus integer')
    if signature=='b' and type(data) is not bool:raise ProtocolError('Invalid D-Bus boolean')
    if signature=='ay' and (type(data) is not list or len(data)!=16 or any(type(v) is not int or not 0<=v<=255 for v in data)):
        raise ProtocolError('Invalid InvocationID bytes')
    return data


def _safe_host():
    for path in ('/usr','/usr/bin','/run','/run/dbus'):
        s=os.stat(path,follow_symlinks=False)
        if not stat.S_ISDIR(s.st_mode) or s.st_uid!=0 or s.st_mode&0o022:
            raise ProtocolError('Untrusted system bus or tool ancestor')
    s=os.stat(BUSCTL,follow_symlinks=False);b=os.stat(BUS,follow_symlinks=False)
    if (not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_mode&0o7022 or not s.st_mode&0o111 or
            not stat.S_ISSOCK(b.st_mode) or b.st_uid!=0):
        raise ProtocolError('Trusted local system bus and busctl required')
    return (s.st_dev,s.st_ino,s.st_mtime_ns,s.st_ctime_ns,b.st_dev,b.st_ino)



def _allowed(args):
    """Independent last-mile allowlist, including destinations and unit names."""
    if type(args) is not tuple or not all(type(a) is str for a in args):return False
    unique=lambda s:re.fullmatch(r':[0-9]+\.[0-9]+',s) is not None
    if len(args)==7 and args[0]=='call' and args[5]=='s':
        _,dest,path,iface,method,_,arg=args
        if (dest,path,iface)==(DBUS,DBUS_PATH,DBUS):
            return ((method=='GetNameOwner' and arg==NAME) or
                    (method in ('GetConnectionUnixUser','GetConnectionUnixProcessID') and unique(arg)))
        return (unique(dest) and path==MANAGER and iface==NAME+'.Manager' and method=='GetUnit' and
                re.fullmatch(r'(?:sofia-vm-[0-9a-f]{32}\.service|sofia_vm_[0-9a-f]{32}\.slice)',arg) is not None)
    if len(args)==5 and args[0]=='get-property':
        _,dest,path,iface,prop=args
        if not unique(dest) or re.fullmatch(r'/org/freedesktop/systemd1/unit/[A-Za-z0-9_]+',path) is None:return False
        limits={x[0] for x in LIMITS.values()}
        allowed={UNIT:{'Id','InvocationID','ActiveState'},SLICE:limits|{'ControlGroup'},
                 SERVICE:limits|{x[0] for x in SERVICE_VALUES.values()}|{'MainPID','ControlGroup','RuntimeMaxUSec','RuntimeRandomizedExtraUSec','Slice'}}
        return prop in allowed.get(iface,set())
    return False

def _run(args,deadline):
    # Only called with the fixed read-only operations below, never user commands.
    if not _allowed(args):raise ProtocolError('Unregistered system bus operation')
    if os.getuid()!=os.geteuid() or os.geteuid()==0:raise ProtocolError('Nonroot system bus read required')
    before=_safe_host();remain=deadline-time.monotonic()
    if remain<=0:raise ProtocolError('Manager read deadline expired')
    # Fixed scalar properties and trusted root bus. No arbitrary GetAll output.
    try:
        result=subprocess.run([BUSCTL,'--address=unix:path='+BUS,'--no-pager','--json=short',
            '--auto-start=no','--allow-interactive-authorization=no','--timeout=2s',*args],
            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
            env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},cwd='/',timeout=min(3,remain),check=False)
    except (OSError,subprocess.TimeoutExpired):raise ProtocolError('System bus read unavailable') from None
    if result.returncode or len(result.stdout)>4096 or _safe_host()!=before or time.monotonic()>=deadline:
        raise ProtocolError('System bus read failed or changed')
    return result.stdout


class BusReader:
    """Fixed read-only methods through trusted busctl, never calls StartUnit/StopUnit.

    runner is an injected test transport, not a configurable remote endpoint.
    A read snapshot is non-atomic and cannot authorize exec. Production still
    needs a retained PID1 bus connection, pinned cgroup FDs and a live supervisor.
    """
    def __init__(self,runner=None):self._runner=_run if runner is None else runner

    def _call(self,dest,path,iface,method,arg,reply,deadline):
        return _wire(self._runner(('call',dest,path,iface,method,'s',arg),deadline),reply,method=True)

    def _get(self,dest,path,iface,prop,sig,deadline):
        return _wire(self._runner(('get-property',dest,path,iface,prop),deadline),sig,method=False)

    def _owner(self,deadline):
        owner=self._call(DBUS,DBUS_PATH,DBUS,'GetNameOwner',NAME,'s',deadline)
        if re.fullmatch(r':[0-9]+\.[0-9]+',owner) is None:raise ProtocolError('Unique systemd owner required')
        uid=self._call(DBUS,DBUS_PATH,DBUS,'GetConnectionUnixUser',owner,'u',deadline)
        pid=self._call(DBUS,DBUS_PATH,DBUS,'GetConnectionUnixProcessID',owner,'u',deadline)
        if uid!=0 or pid!=1:raise ProtocolError('System manager is not root PID 1')
        return owner

    def identity(self):
        """Read-only PID1 availability check; no unit name or service activation."""
        deadline=time.monotonic()+10
        first=self._owner(deadline)
        if self._owner(deadline)!=first:raise ProtocolError('Manager owner changed')
        return {'pid1_owner_observed':True,'unit_verified':False,'live_enabled':False,'execution_enabled':False}

    def observe(self,c):
        plan=manager_plan(c);deadline=time.monotonic()+30;owner=self._owner(deadline)
        def path(name):
            p=self._call(owner,MANAGER,NAME+'.Manager','GetUnit',name,'o',deadline)
            if re.fullmatch(r'/org/freedesktop/systemd1/unit/[A-Za-z0-9_]+',p) is None:raise ProtocolError('Invalid unit object path')
            return p
        u=path(plan['unit']);s=path(plan['Slice'])
        def get(obj,iface,prop,sig):return self._get(owner,obj,iface,prop,sig,deadline)
        def identities():
            return (get(u,UNIT,'Id','s'),get(s,UNIT,'Id','s'),bytes(get(u,UNIT,'InvocationID','ay')).hex(),
                    get(u,UNIT,'ActiveState','s'),get(u,SERVICE,'MainPID','u'),
                    get(u,SERVICE,'ControlGroup','s'),get(s,SLICE,'ControlGroup','s'))
        before=identities();values={}
        specs=dict(SERVICE_VALUES,**LIMITS,RuntimeMaxSec=('RuntimeMaxUSec','t',plan['RuntimeMaxSec']*1000000),Slice=('Slice','s',plan['Slice']))
        for k,(prop,sig,expected) in specs.items():
            if get(u,SERVICE,prop,sig)!=expected:raise ProtocolError('Manager service property mismatch: '+k)
            values[k]=plan[k]
        for k,(prop,sig,expected) in LIMITS.items():
            if get(s,SLICE,prop,sig)!=expected:raise ProtocolError('Manager slice property mismatch: '+k)
        # Runtime randomized extra would weaken the independent systemd deadline.
        if get(u,SERVICE,'RuntimeRandomizedExtraUSec','t')!=0:raise ProtocolError('Randomized runtime extra refused')
        if before!=identities() or self._owner(deadline)!=owner or time.monotonic()>=deadline:
            raise ProtocolError('Manager changed during read')
        with open('/proc/sys/kernel/random/boot_id','r',encoding='ascii') as f:boot=f.read(64).strip().replace('-','')
        _manager_id(boot)
        unit,slice_name,inv,state,pid,service_path,slice_path=before
        result=ManagerSnapshot(canonical({'version':1,'unit':unit,'slice':slice_name,'contract':c.digest,
            'boot_id':boot,'invocation_id':inv,'state':state,'main_pid':pid,'service_path':service_path,
            'slice_path':slice_path,'properties':values,'slice_limits':plan['slice_limits']}))
        check_snapshot(c,result)
        return result
