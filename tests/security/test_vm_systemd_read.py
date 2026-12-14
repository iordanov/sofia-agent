"""Read-only systemd adapter: typed synthetic D-Bus replies, never service activation."""
import os
import pytest
from sofia.integration import vm_systemd_read as bus, vm_cgroup as cg, vm_acceptance as vm
from sofia.integration.vm_initramfs import overlay, SCRIPTS
from sofia.integration.protocol import ProtocolError
from sofia.adapters.outbound.development.manifest import canonical


@pytest.fixture
def contract():
    return vm.contract(b'kernel',b'base',overlay({'src/sofia/__init__.py':b'# test',**{'deployment/gentoo/'+s:b'# test' for s in SCRIPTS}}),'0'*64)


class FakeBus:
    def __init__(self,c,damage=None):
        self.plan=cg.manager_plan(c);self.damage=damage;self.calls=[];self.owner_calls=0;self.inv_calls=0
    def __call__(self,args,deadline):
        self.calls.append(args);p=self.plan
        if args[0]=='call':
            _,dest,path,iface,method,sig,arg=args
            assert sig=='s' and method in ('GetNameOwner','GetConnectionUnixUser','GetConnectionUnixProcessID','GetUnit')
            if method=='GetNameOwner':
                self.owner_calls+=1;typ='s';value=':1.9' if self.damage=='owner_change' and self.owner_calls>1 else ':1.1'
                if self.damage=='owner_format':value='org.fake'
            elif method=='GetConnectionUnixUser':typ='u';value=1000 if self.damage=='uid' else 0
            elif method=='GetConnectionUnixProcessID':typ='u';value=2 if self.damage=='pid' else 1
            else:
                assert dest==':1.1' and arg in (p['unit'],p['Slice']);typ='o'
                value='/org/freedesktop/systemd1/unit/'+('service' if arg==p['unit'] else 'slice')
                if self.damage=='object_path':value='/bad'
            return canonical({'type':typ,'data':[value]})
        assert args[0]=='get-property';_,dest,path,iface,prop=args;assert dest==':1.1'
        service=path.endswith('/service')
        if prop=='Id':typ='s';value=p['unit'] if service else p['Slice']
        elif prop=='InvocationID':
            typ='ay';self.inv_calls+=1;value=[2]*16 if self.damage=='inv_change' and self.inv_calls>1 else [1]*16
        elif prop=='ActiveState':typ='s';value='active'
        elif prop=='MainPID':typ='u';value=123
        elif prop=='ControlGroup':typ='s';value='/'+p['Slice']+('/'+p['unit'] if service else '')
        elif prop=='RuntimeMaxUSec':typ='t';value=p['RuntimeMaxSec']*1000000
        elif prop=='RuntimeRandomizedExtraUSec':typ='t';value=1 if self.damage=='random_extra' else 0
        elif prop=='Slice':typ='s';value=p['Slice']
        else:
            specs=dict(bus.SERVICE_VALUES,**bus.LIMITS);typ,value=next((sig,v) for name,sig,v in specs.values() if name==prop)
        if self.damage=='limit' and prop=='TasksMax':value=999
        if self.damage=='slice_limit' and not service and prop=='MemoryMax':value=123
        if self.damage=='type' and prop=='Delegate':typ='s'
        return canonical({'type':typ,'data':value})


def test_pid1_identity(contract):
    fake=FakeBus(contract);assert bus.BusReader(fake).identity()=={'pid1_owner_observed':True,'unit_verified':False,'live_enabled':False,'execution_enabled':False}
    assert len(fake.calls)==6 and all(x[0]=='call' for x in fake.calls)


def test_manager_observe(contract):
    fake=FakeBus(contract);snap=bus.BusReader(fake).observe(contract)
    assert snap.data['main_pid']==123 and snap.data['state']=='active' and snap.data['contract']==contract.digest
    assert all(x[0] in ('get-property','call') for x in fake.calls)


@pytest.mark.parametrize('damage',['owner_change','owner_format','uid','pid','object_path','inv_change','random_extra','limit','slice_limit','type'])
def test_manager_fail(contract,damage):
    with pytest.raises(ProtocolError):bus.BusReader(FakeBus(contract,damage)).observe(contract)


@pytest.mark.parametrize('raw,sig,method',[(b'{}','s',False),(b'{"type":"s","data":["x","y"]}','s',True),
    (b'{"type":"b","data":1}','b',False),(b'{"type":"u","data":true}','u',False),
    (b'{"type":"t","data":-1}','t',False),(b'{"type":"ay","data":[1]}','ay',False),
    (b'{"type":"s","data":""}','s',False),(b'{"type":"u","data":1}','s',False)])
def test_wire_bad(raw,sig,method):
    with pytest.raises(ProtocolError):bus._wire(raw,sig,method=method)


def test_bus_read_only_commands(contract,monkeypatch):
    # Verify actual subprocess argv without executing system bus tools.
    from types import SimpleNamespace
    calls=[];monkeypatch.setattr(bus,'_safe_host',lambda:(1,2,3));monkeypatch.setattr(bus,'time',SimpleNamespace(monotonic=lambda:0))
    def run(argv,**kw):calls.append((argv,kw));return SimpleNamespace(returncode=0,stdout=b'{"type":"s","data":[":1.1"]}')
    monkeypatch.setattr(bus,'subprocess',SimpleNamespace(run=run,DEVNULL=-1,PIPE=-1,TimeoutExpired=TimeoutError))
    args=('call',bus.DBUS,bus.DBUS_PATH,bus.DBUS,'GetNameOwner','s',bus.NAME)
    assert bus._run(args,10).startswith(b'{');argv,kw=calls[0]
    assert argv[0]==bus.BUSCTL and '--auto-start=no' in argv and '--allow-interactive-authorization=no' in argv
    assert kw['env']=={'PATH':'/usr/bin:/bin','LC_ALL':'C'} and kw['timeout']<=3


@pytest.mark.parametrize('args',[('call',':1.2',bus.MANAGER,bus.NAME+'.Manager','StartUnit','s','sofia-vm-'+'a'*32+'.service'),
    ('call',':1.2',bus.MANAGER,bus.NAME+'.Manager','GetUnit','s','sshd.service'),
    ('call',bus.NAME,bus.MANAGER,bus.NAME+'.Manager','GetUnit','s','sofia-vm-'+'a'*32+'.service'),
    ('get-property',':1.2','/org/freedesktop/systemd1/unit/service',bus.SERVICE,'Environment'),
    ('set-property',':1.2','/org/freedesktop/systemd1/unit/service',bus.SERVICE,'MemoryMax'),
    ('call',bus.DBUS,bus.DBUS_PATH,bus.DBUS,'GetNameOwner','s','org.other')])
def test_last_mile_allowlist_denies(args):
    assert not bus._allowed(args)
    with pytest.raises(ProtocolError):bus._run(args,100)


def test_last_mile_allowlist_accepts_reader_calls(contract):
    fake=FakeBus(contract);bus.BusReader(fake).observe(contract)
    assert all(bus._allowed(args) for args in fake.calls)
