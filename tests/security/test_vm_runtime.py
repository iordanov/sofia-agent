"""Offline runtime and cgroup contract checks; no privileged or live operation."""
from dataclasses import replace
import hashlib
import importlib.util
import os
from pathlib import Path
import stat

import pytest
from sofia.integration import vm_runtime as rt, vm_cgroup as cg, vm_acceptance as vm
from sofia.integration.vm_initramfs import overlay, SCRIPTS
from sofia.integration.protocol import ProtocolError
from sofia.infrastructure.linux.filesystem import IsolationError


@pytest.fixture
def files():
    return {'bin/sh':(0o555,b'\x7fELF shell fixture'), 'usr/bin/python3':(0o555,b'\x7fELF python fixture'),
            'usr/lib/python3.13/os.py':(0o444,b'# fixture'),
            'usr/lib/python3.13/encodings/__init__.py':(0o444,b'# fixture')}


@pytest.fixture
def contract():
    return vm.contract(b'fake kernel', b'base',overlay({'src/sofia/__init__.py':b'# test',
        **{'deployment/gentoo/'+s:b'# fixture' for s in SCRIPTS}}),'0'*64)


@pytest.fixture
def group():
    return cg.GroupObservation((1,2,3),True,False,(123,),cg.MEMORY_MAX,0,cg.PIDS_MAX,(cg.CPU_QUOTA,cg.CPU_PERIOD))


@pytest.fixture
def binding(contract,group):
    return cg.WatchBinding(contract,'1'*32,'2'*32,group.identity,1000000000)


def decision(b,g,**changes):
    args=dict(boot_id=b.boot_id,invocation_id=b.invocation_id,now_ns=b.started_ns+1000,state='active',controller_alive=True,manager_stop_confirmed=False)
    args.update(changes)
    return cg.watchdog(b,g,**args)


def test_kernel_fragment():
    result=rt.kernel_config(rt.config_fragment().encode())
    assert result['profile_satisfied'] and not result['boot_verified'] and not result['live_enabled']
    assert not result['missing_or_not_builtin'] and not result['forbidden_enabled']
    path=Path(__file__).resolve().parents[2]/'deployment/gentoo/sofia-vm-kernel.config'
    assert path.read_text()==rt.config_fragment()


@pytest.mark.parametrize('symbol',rt.REQUIRED)
@pytest.mark.parametrize('value',['m','n'])
def test_kernel_requires_builtin(symbol,value):
    raw=rt.config_fragment().replace('CONFIG_'+symbol+'=y\n','CONFIG_'+symbol+'='+value+'\n').encode()
    r=rt.kernel_config(raw)
    assert not r['profile_satisfied'] and r['missing_or_not_builtin']==['CONFIG_'+symbol]


@pytest.mark.parametrize('symbol',rt.DISABLED)
def test_kernel_forbids(symbol):
    r=rt.kernel_config(rt.config_fragment().replace('# CONFIG_'+symbol+' is not set','CONFIG_'+symbol+'=y').encode())
    assert not r['profile_satisfied'] and r['forbidden_enabled']==['CONFIG_'+symbol]


@pytest.mark.parametrize('bad',[b'',b'CONFIG_X=y',b'CONFIG_X=garbage\n',b'CONFIG_X=y\nCONFIG_X=m\n',b'CONFIG_X=y\n# CONFIG_X is not set\n',b'\xff\n',b'CONFIG_X=y\r\n',b'CONFIG_X=y\x00\n',b'CONFIG_X=y\nCONFIG_X=\n'])
def test_kernel_bad_config(bad):
    with pytest.raises(ProtocolError):rt.kernel_config(bad)


def test_kernel_actual_config_syntax():
    r=rt.kernel_config(b'# kernel\nCONFIG_MTD_NETtel=m\nCONFIG_MTD_REDBOOT_DIRECTORY_BLOCK=-1\nCONFIG_LOCALVERSION="-x"\nCONFIG_HEX=0x100\n')
    assert not r['profile_satisfied'] and len(r['missing_or_not_builtin'])==len(rt.REQUIRED)


def test_base_roundtrip(files):
    raw=rt.base_archive(files)
    assert rt.verify_base(raw)==files and raw==rt.base_archive(dict(reversed(list(files.items()))))
    assert b'SOFIA_RUNTIME_PREPARATION_ONLY' in raw
    inv=rt.inventory(raw)
    assert inv['base_sha256']==hashlib.sha256(raw).hexdigest() and not inv['boot_verified'] and not inv['dependencies_verified']
    assert inv['files']==sorted(inv['files'],key=lambda x:x['path'])


@pytest.mark.parametrize('path',['init','opt/sofia/evil','run/state','/usr/bin/test','usr/bin/../bad','usr/bin/.x','usr/bin/a\\b','dev/null','etc/shadow','usr/bin/é','usr/bin//a','usr/bin/'])
def test_base_bad_path(files,path):
    files[path]=(0o444,b'x')
    with pytest.raises(ProtocolError):rt.base_archive(files)


@pytest.mark.parametrize('mode',[0o644,0o755,0o4755,0o777,stat.S_IFLNK|0o777,True,'0444'])
def test_base_bad_mode(files,mode):
    files['usr/bin/other']=(mode,b'x')
    with pytest.raises(ProtocolError):rt.base_archive(files)


@pytest.mark.parametrize('path',['bin/sh','usr/bin/python3','usr/lib/python3.13/os.py','usr/lib/python3.13/encodings/__init__.py'])
def test_base_incomplete(files,path):
    del files[path]
    with pytest.raises(ProtocolError):rt.base_archive(files)


@pytest.mark.parametrize('damage',['owner','mode','name','init','header','trailer','extra','truncation','size','mtime','padding'])
def test_base_noncanonical(files,damage):
    raw=bytearray(rt.base_archive(files))
    if damage=='owner':raw[6+2*8+7]=49
    elif damage=='mode':raw[6+1*8+7]=49
    elif damage=='name':raw[110]=88
    elif damage=='init':raw[raw.index(b'SOFIA_RUNTIME_PREPARATION_ONLY')]=88
    elif damage=='header':raw[0]=88
    elif damage=='trailer':raw[raw.index(b'TRAILER!!!')]=88
    elif damage=='extra':raw.extend(bytes(512))
    elif damage=='truncation':raw=raw[:-512]
    elif damage=='size':raw[6+6*8+7]=49
    elif damage=='mtime':raw[6+5*8+7]=49
    else:raw[-1]=49
    with pytest.raises(ProtocolError):rt.verify_base(bytes(raw))


def test_base_collision_and_size(files,monkeypatch):
    files['usr/lib/python3.13']=(0o444,b'x')
    with pytest.raises(ProtocolError):rt.base_archive(files)
    del files['usr/lib/python3.13'];monkeypatch.setattr(rt,'MAX_BASE',10)
    with pytest.raises(ProtocolError):rt.base_archive(files)


@pytest.fixture
def stage(tmp_path,files):
    for path,(mode,raw) in files.items():
        p=tmp_path/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw);p.chmod(mode)
    rows=rt.inventory(rt.base_archive(files))['files']
    fd=os.open(tmp_path,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
    try:yield tmp_path,fd,rows
    finally:os.close(fd)


def test_stage_read_only(stage,files):
    p,fd,rows=stage
    (p/'secret-not-in-manifest').write_bytes(b'not exported')
    assert rt.verify_base(rt.base_from_stage(fd,rows))==files


@pytest.mark.parametrize('damage',['symlink','hardlink','mode','digest','size','duplicate','path','unsafe_root','fifo','directory'])
def test_stage_reject(stage,damage):
    p,fd,rows=stage;target=p/'bin/sh'
    if damage=='symlink':target.unlink();target.symlink_to('/bin/sh')
    elif damage=='hardlink':os.link(target,p/'alias')
    elif damage=='mode':target.chmod(0o777)
    elif damage=='digest':rows[0]['sha256']='0'*64
    elif damage=='size':rows[0]['bytes']+=1
    elif damage=='duplicate':rows.append(rows[0])
    elif damage=='path':rows[0]['path']='usr/bin/../../etc/passwd'
    elif damage=='unsafe_root':p.chmod(0o777)
    elif damage=='fifo':target.unlink();os.mkfifo(target)
    else:target.unlink();target.mkdir()
    with pytest.raises((ProtocolError,IsolationError,OSError)):rt.base_from_stage(fd,rows)


def test_manager_plan(contract):
    p=cg.manager_plan(contract)
    assert p['contract']==contract.digest and p['unit']=='sofia-vm-'+contract.ticket.data['vm']+'.service'
    assert p['KillMode']=='control-group' and p['Restart']=='no' and p['SendSIGKILL'] and not p['Delegate']
    assert p['RuntimeMaxSec']==contract.data['host_seconds'] and p['MemoryMax']==cg.MEMORY_MAX
    assert 'ExecStart' not in p and not p['live_enabled'] and not p['execution_enabled']


@pytest.mark.parametrize('bad',[b'',b'populated 1',b'populated 1\n',b'populated 0\nfrozen 2\n',b'populated 1\nfrozen 0\npopulated 0\n',b'populated -1\nfrozen 0\n',b'populated 01\nfrozen 0\n',b'populated 1\nfrozen 0\nx 99999999999999999999\n',b'populated  1\nfrozen 0\n'])
def test_events_bad(bad):
    with pytest.raises(ProtocolError):cg.events(bad)


def test_events_extra():
    assert cg.events(b'populated 0\nfrozen 1\nnew_event 17\n')==(False,True)
    assert cg._number(b'max\n') is None and cg._cpu(b'max 100000\n')==(None,100000)


@pytest.mark.parametrize('raw',[b'1',b'-1\n',b'00\n',b'9223372036854775808\n',b'max 100000\n'])
def test_invalid_limit(raw):
    with pytest.raises(ProtocolError):cg._number(raw)


@pytest.mark.parametrize('raw',[b'1 100000\n',b'200000 1\n',b'200000 1000001\n',b'200000 100000',b'200000  100000\n',b'-1 100000\n'])
def test_invalid_cpu(raw):
    with pytest.raises(ProtocolError):cg._cpu(raw)


def test_group_actual_read_only(tmp_path):
    fd=os.open(tmp_path,os.O_RDONLY|os.O_DIRECTORY)
    try:
        with pytest.raises((ProtocolError,IsolationError)):cg.observe(fd)
    finally:os.close(fd)
    # Inspect the existing cgroup2 root only; do not create or alter any group.
    if not Path('/sys/fs/cgroup/cgroup.controllers').is_file():pytest.skip('cgroup2 unavailable')
    fd=os.open('/sys/fs/cgroup',os.O_RDONLY|os.O_DIRECTORY)
    try:
        assert cg._identity(fd)[1]>0
        with pytest.raises(ProtocolError):cg._read(fd,'cgroup.kill')
        with cg.current_group(fd) as current:
            try:raw=cg._read(current,'cgroup.events')
            except FileNotFoundError:raw=None  # real cgroup2 hierarchy root may lack events
            if raw is not None:assert type(cg.events(raw)[0]) is bool
    finally:os.close(fd)


@pytest.mark.parametrize('damage',['changing','identity','type','missing','limit','pids'])
def test_snapshot_validation(monkeypatch,group,damage):
    reads={'cgroup.events':b'populated 1\nfrozen 0\n','cgroup.type':b'domain\n','cgroup.procs':b'123\n',
           'memory.max':b'2147483648\n','memory.swap.max':b'0\n','pids.max':b'128\n','cpu.max':b'200000 100000\n'}
    identities=iter([group.identity,(1,99,3) if damage=='identity' else group.identity])
    monkeypatch.setattr(cg,'_identity',lambda fd:next(identities))
    n=0
    def read(fd,name):
        nonlocal n
        if name=='cgroup.events':
            n+=1
            if damage=='changing' and n==2:return b'populated 0\nfrozen 0\n'
        if damage=='type' and name=='cgroup.type':return b'threaded\n'
        if damage=='missing' and name=='pids.max':raise FileNotFoundError()
        if damage=='limit' and name=='memory.max':return b'bad\n'
        if damage=='pids' and name=='cgroup.procs':return b'0\n'
        return reads[name]
    monkeypatch.setattr(cg,'_read',read)
    with pytest.raises((ProtocolError,OSError)):cg.observe(999)


def test_snapshot_good(monkeypatch,group):
    monkeypatch.setattr(cg,'_identity',lambda fd:group.identity)
    reads={'cgroup.events':b'populated 1\nfrozen 0\n','cgroup.type':b'domain\n','cgroup.procs':b'123\n',
           'memory.max':b'2147483648\n','memory.swap.max':b'0\n','pids.max':b'128\n','cpu.max':b'200000 100000\n'}
    monkeypatch.setattr(cg,'_read',lambda fd,name:reads[name])
    assert cg.observe(999)==group


def test_watchdog_monitor_and_empty(binding,group):
    assert decision(binding,group)['action']=='MONITOR'
    empty=replace(group,populated=False,pids=())
    r=decision(binding,empty,state='inactive',manager_stop_confirmed=True)
    assert r['action']=='EMPTY_EVIDENCE_ONLY' and not r['vm_destruction_verified'] and not r['execution_enabled']


@pytest.mark.parametrize('changes',[{'controller_alive':False},{'now_ns':181000000000},{'state':'failed'},{'state':'deactivating'},{'state':'inactive'},{'manager_stop_confirmed':True}])
def test_watchdog_stop(binding,group,changes):
    assert decision(binding,group,**changes)['action']=='REQUEST_MANAGER_STOP'


@pytest.mark.parametrize('changes',[{'boot_id':'3'*32},{'invocation_id':'4'*32},{'now_ns':0}])
def test_watchdog_identity_and_state(binding,group,changes):
    assert decision(binding,group,**changes)['action']=='QUARANTINE_REQUIRED'


@pytest.mark.parametrize('changes',[{'memory':None},{'swap':1},{'tasks':129},{'cpu':(None,100000)},{'frozen':True}])
def test_watchdog_tampered_limits(binding,group,changes):
    assert decision(binding,replace(group,**changes))['action']=='REQUEST_MANAGER_STOP'


def test_watchdog_missing_or_recreated_group(binding,group):
    assert decision(binding,None)['action']=='QUARANTINE_REQUIRED'
    assert decision(binding,replace(group,identity=(1,44,3)))['action']=='QUARANTINE_REQUIRED'
    assert decision(binding,replace(group,populated=False,pids=()),state='inactive')['action']=='QUARANTINE_REQUIRED'


@pytest.mark.parametrize('changes',[{'identity':(1,0,3)},{'identity':(1,2)},{'pids':(0,)},{'pids':(1,1)},{'pids':('1',)},{'populated':False},{'frozen':0},{'memory':True},{'cpu':(10,100000)}])
def test_invalid_observation(group,changes):
    with pytest.raises(ProtocolError):replace(group,**changes)


@pytest.mark.parametrize('changes',[{'boot_id':'0'*32},{'invocation_id':'invalid'},{'group':(1,0,3)},{'started_ns':True}])
def test_invalid_binding(binding,changes):
    with pytest.raises(ProtocolError):replace(binding,**changes)


def test_wrong_watchdog_inputs(binding,group):
    with pytest.raises(ProtocolError):decision(binding,group,controller_alive=1)
    with pytest.raises(ProtocolError):decision(binding,group,state='unknown')
    with pytest.raises(ProtocolError):cg.manager_plan(None)


def test_probe_no_launch(monkeypatch,capsys):
    import json
    path=Path(__file__).resolve().parents[2]/'deployment/gentoo/offline_vm_runtime_probe.py'
    spec=importlib.util.spec_from_file_location('offline_vm_runtime_probe',path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    assert module.main([])==0
    r=json.loads(capsys.readouterr().out)
    assert r['base_fixture_verified'] and not r['vm_started'] and not r['mount_performed'] and not r['live_enabled'] and not r['execution_enabled']


@pytest.mark.parametrize('bad',[b'',b'0::/x',b'1:cpu:/x\n',b'0::/x\n0::/y\n',b'0::/x/../y\n',b'0::/x//y\n',b'0::relative\n',b'0::/x/./y\n',b'0::/x/\n',b'0::/x y\n'])
def test_unified_path_bad(bad):
    with pytest.raises(ProtocolError):cg.unified_path(bad)


def test_unified_path():
    assert cg.unified_path(b'0::/\n') is None
    assert cg.unified_path(b'0::/user.slice/user-1000.slice/session-3.scope\n')=='user.slice/user-1000.slice/session-3.scope'


def test_unified_path_konsole_scope():
    path='user.slice/user-1000.slice/user@1000.service/app.slice/app-org.kde.konsole-2643.scope/tab(3488).scope'
    assert cg.unified_path(b'0::/'+path.encode('ascii')+b'\n')==path
    for suffix in (b'/../escape', b'/./x', b'//x', b'/x;id', b'/x\x00'):
        with pytest.raises(ProtocolError):
            cg.unified_path(b'0::/'+path.encode('ascii')+suffix+b'\n')


def test_config_embedded_initramfs_denied():
    raw=rt.config_fragment().replace('CONFIG_INITRAMFS_SOURCE=""','CONFIG_INITRAMFS_SOURCE="/tmp/rootfs"').encode()
    r=rt.kernel_config(raw)
    assert not r['profile_satisfied'] and r['missing_or_not_empty']==['CONFIG_INITRAMFS_SOURCE']


def test_watchdog_descendants_only(binding,group):
    # The retained parent slice can have no direct PIDs while descendants run.
    child=replace(group,pids=())
    assert decision(binding,child)['action']=='MONITOR'
    assert decision(binding,child,controller_alive=False)['action']=='REQUEST_MANAGER_STOP'


@pytest.fixture
def watchdir(tmp_path):
    tmp_path.chmod(0o700)
    fd=os.open(tmp_path,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
    try:yield tmp_path,fd
    finally:os.close(fd)


@pytest.fixture
def claim(binding):
    return cg.WatchClaim(binding.contract,binding.boot_id,binding.started_ns)


@pytest.mark.skipif(os.geteuid()==0,reason='Independent watch journal is intentionally nonroot')
def test_watch_claim_roundtrip(watchdir,claim,binding):
    p,fd=watchdir
    assert cg.inspect_watch(fd,claim)['status']=='QUARANTINE_REQUIRED'
    assert cg.record_claim(fd,claim)==claim.digest
    assert cg.inspect_watch(fd,claim)['status']=='QUARANTINE_REQUIRED'
    with pytest.raises(FileExistsError):cg.record_claim(fd,claim)
    digest=cg.record_binding(fd,claim,binding)
    assert cg.inspect_watch(fd,claim)['status']=='QUARANTINE_REQUIRED'
    r=cg.inspect_watch(fd,claim,expected_binding_digest=digest)
    assert r['status']=='HISTORICAL_WATCH_BINDING' and r['binding_sha256']==digest
    assert not r['execution_enabled'] and not r['live_enabled']
    assert all(x.stat().st_mode&0o777==0o600 for x in p.iterdir())
    with pytest.raises(FileExistsError):cg.record_binding(fd,claim,binding)


@pytest.mark.skipif(os.geteuid()==0,reason='Independent watch journal is intentionally nonroot')
@pytest.mark.parametrize('damage',['claim','binding','truncated','symlink','hardlink','mode','missing','wrong_claim','binding_mismatch','unsafe_directory','canonical_tamper'])
def test_watch_claim_corruption(watchdir,claim,binding,damage):
    p,fd=watchdir;cg.record_claim(fd,claim);digest=None
    if damage=='binding_mismatch':
        with pytest.raises(ProtocolError):cg.record_binding(fd,claim,replace(binding,boot_id='9'*32))
    else:
        digest=cg.record_binding(fd,claim,binding)
        a=p/cg._watch_name(claim,'claim');b=p/cg._watch_name(claim,'binding')
        if damage=='claim':a.write_bytes(b'{}')
        elif damage=='binding':b.write_bytes(b'{}')
        elif damage=='truncated':b.write_bytes(b.read_bytes()[:-1])
        elif damage=='symlink':b.unlink();b.symlink_to(a)
        elif damage=='hardlink':os.link(b,p/'alias')
        elif damage=='mode':b.chmod(0o644)
        elif damage=='missing':b.unlink()
        elif damage=='wrong_claim':claim=replace(claim,started_ns=claim.started_ns+1)
        elif damage=='unsafe_directory':p.chmod(0o755)
        elif damage=='canonical_tamper':b.write_bytes(cg.canonical(cg._binding_data(claim,replace(binding,invocation_id='a'*32))))
    assert cg.inspect_watch(fd,claim,expected_binding_digest=digest)['status']=='QUARANTINE_REQUIRED'


def test_watch_bad_claim(binding):
    with pytest.raises(ProtocolError):cg.WatchClaim(binding.contract,'0'*32,1)
    with pytest.raises(ProtocolError):cg.WatchClaim(binding.contract,binding.boot_id,-1)
    with pytest.raises(ProtocolError):cg.WatchClaim(None,binding.boot_id,1)
