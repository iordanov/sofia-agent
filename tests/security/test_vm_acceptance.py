"""Offline and real inert-process tests. No QEMU launch or mount syscall."""
import base64
import errno
import fcntl
import importlib.util
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest
from sofia.adapters.outbound.development.manifest import canonical
from sofia.integration import vm_acceptance as v, vm_controller as controller
from sofia.integration.protocol import ProtocolError
from sofia.integration.vm_initramfs import overlay, verify_overlay, SCRIPTS
from sofia.integration.vm_provisioning import fixtures, receipt
from sofia.integration.vm_provisioning_journal import _header, _entry


@pytest.fixture
def sources():
    return {'src/sofia/__init__.py':b'# test\n', 'src/sofia/x.py':b'x=1\n',
            **{'deployment/gentoo/'+s:b'# fixture\n' for s in SCRIPTS}}


@pytest.fixture
def assets(sources):
    return b'fake kernel', b'base', overlay(sources)


@pytest.fixture
def c(assets):
    return v.contract(*assets,'0'*64)


def changed(c,key,value):
    d=c.data;d[key]=value
    return canonical(d)


def evidence(c, *, root=None,sender=None,fault=None,damage=None):
    t=c.ticket;case=c.data['case']
    with fixtures() as (plan,_,_):
        rows=[{'target':s[0],'id':i+1,'device':[7,i],'sha256':s[1],'manifest':s[3]} for i,s in enumerate(plan.specifications)]
        o={'plan':plan.digest.value,'namespace':[1,2],'mounts':rows,'namespace_cleanup_observed':True,
           'loop_detach_observed':True,'execution_enabled':False}
        entries=[_header(t),_entry('VERIFIED')]
        if case!='disconnect':entries.append(_entry('MOUNTING'))
        if case=='normal':entries.append(_entry('CLEANED',receipt(t,o)))
        raw=b''.join(canonical(e)+b'\n' for e in entries)
    root0,sender0,fault0={'normal':(0,0,'none'),'disconnect':(2,0,'none'),
        'crash-before-mount':(-9,2,'before-mount'),'crash-after-first-mount':(-9,2,'after-first-mount')}[case]
    return v.guest_result(t,c.digest,case,root0 if root is None else root,sender0 if sender is None else sender,
                          raw if damage is None else damage(raw),fault0 if fault is None else fault)


def observation(raw,**kwargs):
    data=dict(serial=b'kernel boot\r\n'+v.MARKER+raw+b'\r\n',elapsed_ms=1000,returncode=0,reaped=True,timed_out=False,overflow=False)
    data.update(kwargs);return v.HostObservation(**data)


def test_overlay_roundtrip(sources):
    raw=overlay(sources)
    assert raw==overlay(dict(reversed(list(sources.items()))))
    assert verify_overlay(raw)==sources and len(raw)%512==0
    assert raw.startswith(b'070701') and b'TRAILER!!!' in raw


@pytest.mark.parametrize('bad',['/init','../x.py','src/sofia/../x.py','src/sofia/.hidden.py','src/sofia/x.so',
    'src/sofia/é.py','deployment/gentoo/evil.py','src/sofia/a\\b.py','src/sofia/./x.py','src/sofia/'+('x'*250)+'.py'])
def test_overlay_bad_names(sources,bad):
    sources[bad]=b'x'
    with pytest.raises(ProtocolError):overlay(sources)


@pytest.mark.parametrize('bad',[b'',b'070701',bytes(512),b'070702'+bytes(506),b'070701'+b'Z'*506])
def test_overlay_bad_format(bad):
    with pytest.raises(ProtocolError):verify_overlay(bad)


@pytest.mark.parametrize('change',['owner','mode','name','padding','trailer','extra','truncated','header','mtime','inode','checksum'])
def test_overlay_mutation(sources,change):
    raw=bytearray(overlay(sources))
    if change=='owner':raw[6+2*8+7]=ord('1')
    elif change=='mode':raw[6+1*8+7]=ord('0')
    elif change=='name':raw[110]=ord('X')
    elif change=='padding':raw[114]=1
    elif change=='trailer':raw[raw.index(b'TRAILER!!!')]=ord('X')
    elif change=='extra':raw.extend(bytes(512))
    elif change=='truncated':raw=raw[:-512]
    elif change=='header':raw[6]=ord('z')
    elif change=='mtime':raw[6+5*8+7]=ord('1')
    elif change=='inode':raw[6+7]=ord('2')
    else:raw[6+12*8+7]=ord('1')
    with pytest.raises(ProtocolError):verify_overlay(bytes(raw))


def test_overlay_incomplete_and_colliding(sources):
    del sources['deployment/gentoo/'+SCRIPTS[0]]
    with pytest.raises(ProtocolError):overlay(sources)
    sources['deployment/gentoo/'+SCRIPTS[0]]=b''
    sources['src/sofia/x.py/y.py']=b''
    with pytest.raises(ProtocolError):overlay(sources)


@pytest.mark.parametrize('key,value',[('version',True),('live_enabled',True),('execution_enabled',True),('case','command'),
    ('host_seconds',True),('host_seconds',9),('host_seconds',601),('host_seconds',30),('qemu_sha256','A'*64),
    ('argv_profile','0'*64),('ticket',{}),('boot',{}),('extra',1)])
def test_contract_tamper(c,key,value):
    with pytest.raises(ProtocolError):v.VMContract(changed(c,key,value))


@pytest.mark.parametrize('key,value',[('kernel',{'sha256':'bad','bytes':1}),('base',{'sha256':'0'*64,'bytes':3}),
    ('overlay',{'sha256':'0'*64,'bytes':511}),('initrd',{'sha256':'0'*64,'bytes':1}),('unknown',{})])
def test_boot_tamper(c,key,value):
    d=c.data;d['boot'][key]=value
    with pytest.raises(ProtocolError):v.VMContract(canonical(d))


def test_contract_rejects_noncanonical(c,assets):
    with pytest.raises(ProtocolError):v.VMContract(c.raw+b'\n')
    with pytest.raises(ProtocolError):v.contract(assets[0],b'x',assets[2],'0'*64)
    with pytest.raises(ProtocolError):v.contract(assets[0],assets[1],b'bad','0'*64)
    d=c.data;d['ticket']['sender_uid']=123
    with pytest.raises(ProtocolError):v.VMContract(canonical(d))


def test_prepare_pins_and_closes(c,assets):
    with v.prepare(c,*assets) as launch:
        argv=launch.argv();fds=launch.fds
        assert argv[0]==v.QEMU and '-nic' in argv and argv[argv.index('-nic')+1]=='none'
        assert not any(x in argv for x in ('-drive','-virtfs','-netdev','-device','-enable-kvm','-qmp'))
        for fd,raw in zip(fds,(assets[0],assets[1]+assets[2])):
            assert os.pread(fd,len(raw),0)==raw and not os.get_inheritable(fd)
            assert fcntl.fcntl(fd,fcntl.F_GET_SEALS)&v._SEALS==v._SEALS
            with pytest.raises(OSError):os.write(fd,b'x')
            with pytest.raises(OSError):os.ftruncate(fd,0)
        t,case,digest=v.guest_context(argv[-1]);assert t.raw==c.ticket.raw and case=='normal' and digest==c.digest
    for fd in fds:
        with pytest.raises(OSError):os.fstat(fd)


@pytest.mark.parametrize('index',[0,1,2])
def test_prepare_changed_asset(c,assets,index):
    values=list(assets);values[index]+=b'x'
    with pytest.raises(ProtocolError):
        with v.prepare(c,*values):pytest.fail('Unverified boot')


def test_swapped_and_duplicate_handles(c,assets):
    with v.prepare(c,*assets) as l:
        with pytest.raises(ProtocolError):v.Launch(c,l.fds[::-1]).argv()
        with pytest.raises(ProtocolError):v.Launch(c,(l.fds[0],l.fds[0])).argv()


@pytest.mark.parametrize('change',['duplicate','unknown','missing','plan','seconds','case','contract','nonascii','too_long'])
def test_guest_tokens(c,change):
    s=v._cmdline(c)
    if change=='duplicate':s+=' sofia.case=normal'
    elif change=='unknown':s+=' sofia.command=sh'
    elif change=='missing':s=s.split(' sofia.case=')[0]
    elif change=='plan':s=s.replace(c.ticket.data['plan'],'0'*64)
    elif change=='seconds':s=s.replace('sofia.seconds=30','sofia.seconds=030')
    elif change=='case':s=s.replace('sofia.case=normal','sofia.case=evil')
    elif change=='contract':s=s.replace(c.digest,'bad')
    elif change=='nonascii':s+=' é'
    else:s+='x'*4096
    with pytest.raises(ProtocolError):v.guest_context(s)


def test_live_gate_first(c,assets,monkeypatch):
    def fail(*a,**k):pytest.fail('Process launch attempted')
    monkeypatch.setattr(v,'subprocess',SimpleNamespace(Popen=fail))
    with v.prepare(c,*assets) as l,pytest.raises(ProtocolError,match='disabled'):
        v.launch_live(l,-1,-1,approved_digest=c.digest)


@pytest.fixture
def root_executable():
    # Gentoo may install BusyBox multicall hardlinks instead of coreutils.
    for p in (Path('/usr/bin/true'),Path('/usr/bin/env'),Path('/bin/ls'),Path(sys.executable).resolve()):
        try:s=p.stat()
        except OSError:continue
        if stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and not s.st_mode&0o7022 and s.st_mode&0o111:
            return p
    pytest.skip('No eligible root-owned single-link reference executable')


def test_mocked_qemu_adapter(assets,tmp_path,monkeypatch,root_executable):
    # Never spawn QEMU or /usr/bin/true. Validate exact exec adapter kwargs.
    raw=root_executable.read_bytes();c=v.contract(*assets,v._sha(raw))
    d=os.open(tmp_path,os.O_RDONLY|os.O_DIRECTORY);fd=os.open(root_executable,os.O_RDONLY|os.O_CLOEXEC)
    calls=[]
    def capture(*a,**kw):calls.append((a,kw));return 'inert-test-double'
    monkeypatch.setattr(v,'LIVE_VM_ENABLED',True);monkeypatch.setattr(v,'subprocess',SimpleNamespace(Popen=capture,DEVNULL=subprocess.DEVNULL,PIPE=subprocess.PIPE,STDOUT=subprocess.STDOUT))
    try:
        with v.prepare(c,*assets) as l:
            with pytest.raises(ProtocolError):v.launch_live(l,fd,d,approved_digest='0'*64)
            assert v.launch_live(l,fd,d,approved_digest=c.digest)=='inert-test-double'
            a,kw=calls[0];assert a==(l.argv(),) and kw['executable']==f'/proc/self/fd/{fd}'
            assert kw['pass_fds']==(fd,d,*l.fds) and kw['close_fds'] and kw['stdin']==subprocess.DEVNULL
            assert 'shell' not in kw and kw['env']['HOME']=='/nonexistent'
    finally:os.close(fd);os.close(d)


def test_qemu_fd_integrity(tmp_path,root_executable):
    fd=os.open(root_executable,os.O_RDONLY|os.O_CLOEXEC)
    try:
        digest=v._sha(root_executable.read_bytes())
        assert v.verify_qemu_fd(fd,digest)==digest
        with pytest.raises(ProtocolError):v.verify_qemu_fd(fd,'0'*64)
    finally:os.close(fd)
    f=tmp_path/'not-qemu';f.write_bytes(b'wrong');f.chmod(0o755)
    fd=os.open(f,os.O_RDONLY)
    try:
        with pytest.raises(ProtocolError):v.verify_qemu_fd(fd,v._sha(b'wrong'))
    finally:os.close(fd)


@pytest.mark.parametrize('case',v.CASES)
def test_correct_guest_case(assets,case):
    c=v.contract(*assets,'0'*64,case=case)
    raw=evidence(c);o=observation(raw)
    assert v.disposition(c,o,destruction_confirmed=True)['status']=='SYNTHETIC_EVIDENCE_ACCEPTABLE'
    assert v.disposition(c,o,destruction_confirmed=False)['status']=='QUARANTINE_REQUIRED'
    assert v.disposition(c,o,destruction_confirmed=True)['execution_enabled'] is False


@pytest.mark.parametrize('case',v.CASES)
@pytest.mark.parametrize('mutation',['journal','root_exit','sender_exit','fault','binding','trailer'])
def test_wrong_guest_case(assets,case,mutation):
    c=v.contract(*assets,'0'*64,case=case)
    if mutation=='journal':raw=evidence(c,damage=lambda x:x[:-1])
    elif mutation=='root_exit':raw=evidence(c,root=42)
    elif mutation=='sender_exit':raw=evidence(c,sender=42)
    elif mutation=='fault':raw=evidence(c,fault='before-mount' if case!='crash-before-mount' else 'after-first-mount')
    elif mutation=='binding':raw=evidence(v.contract(*assets,'0'*64,case=case))
    else:raw=evidence(c)+b' '
    assert v.disposition(c,observation(raw),destruction_confirmed=True)['status']=='QUARANTINE_REQUIRED'


@pytest.mark.parametrize('kwargs',[{'returncode':1},{'returncode':None,'reaped':False},{'timed_out':True},{'overflow':True},{'elapsed_ms':180001}])
def test_external_failure(c,kwargs):
    assert v.disposition(c,observation(evidence(c),**kwargs),destruction_confirmed=True)['status']=='QUARANTINE_REQUIRED'


@pytest.mark.parametrize('serial',[b'',b'SOFIA_VM_RESULT_V1 x',b'SOFIA_VM_RESULT_V1 x\nSOFIA_VM_RESULT_V1 y\n',
    b'SOFIA_VM_RESULT_V1 x\nSOFIA_VM_RESULT_V1 y',b'x'* (v.MAX_SERIAL+1)])
def test_serial_parser_rejects(serial):
    with pytest.raises(ProtocolError):v.extract_result(serial)


@pytest.mark.parametrize('key,value',[('version',True),('journal','%%%'),('journal',None),('root_exit',True),('execution_enabled',True),('fault','other')])
def test_guest_result_fields(c,key,value):
    from sofia.integration.protocol import decode
    d=decode(evidence(c));d[key]=value
    assert v.disposition(c,observation(canonical(d)),destruction_confirmed=True)['status']=='QUARANTINE_REQUIRED'


def test_child_watchdog_normal():
    start=time.monotonic();p=subprocess.Popen([sys.executable,'-c','print("inert")'],stdout=subprocess.PIPE)
    o=v.supervise(p,started=start,end=start+3)
    assert o.serial==b'inert\n' and o.reaped and o.returncode==0 and not o.timed_out


def test_child_watchdog_timeout():
    start=time.monotonic();p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(10)'],stdout=subprocess.PIPE)
    o=v.supervise(p,started=start,end=start+0.15)
    assert o.reaped and o.timed_out and o.returncode==-signal.SIGKILL


def test_child_watchdog_output_limit():
    start=time.monotonic();p=subprocess.Popen([sys.executable,'-c','import os,time;os.write(1,b"x"*300000);time.sleep(10)'],stdout=subprocess.PIPE)
    o=v.supervise(p,started=start,end=start+3)
    assert o.overflow and o.reaped and len(o.serial)==v.MAX_SERIAL


def test_child_watchdog_exit_before_attach():
    start=time.monotonic();p=subprocess.Popen([sys.executable,'-c','print("done")'],stdout=subprocess.PIPE);p.wait()
    o=v.supervise(p,started=start,end=start+3)
    assert o.reaped and o.serial==b'done\n'


def test_watchdog_bad_deadline():
    p=subprocess.Popen([sys.executable,'-c','pass'],stdout=subprocess.PIPE)
    try:
        with pytest.raises(ProtocolError):v.supervise(p,started=0,end=0)
    finally:p.wait();p.stdout.close()


@pytest.fixture
def directory(tmp_path):
    tmp_path.chmod(0o700);fd=os.open(tmp_path,os.O_RDONLY|os.O_DIRECTORY)
    try:yield fd,tmp_path
    finally:os.close(fd)


@pytest.mark.parametrize("boundary", [False, True])
def test_controller_journal(c,assets,directory,monkeypatch,boundary):
    if boundary:
        import math
        start=math.nextafter(256.0,0.0)
        assert (start+c.data["host_seconds"])-start != c.data["host_seconds"]
        monkeypatch.setattr(controller,"time",SimpleNamespace(monotonic=lambda:start))
    fd,path=directory;calls=[]
    def adapter(launch,started,end):
        assert (path/controller._name(c)).read_bytes()==canonical(controller._pending(c))+b'\n'
        calls.append(launch.fds);assert end==started+c.data['host_seconds']
        return observation(evidence(c)),True
    result=controller.run_simulated(fd,c,*assets,adapter)
    assert result['status']=='SIMULATED_ACCEPTABLE' and controller.recover(fd,c)==result
    with pytest.raises(FileExistsError):controller.run_simulated(fd,c,*assets,adapter)
    assert len(calls)==1


def test_controller_adapter_crash(c,assets,directory):
    fd,path=directory
    def broken(*args):raise RuntimeError('simulated controller crash')
    with pytest.raises(RuntimeError):controller.run_simulated(fd,c,*assets,broken)
    assert controller.recover(fd,c)['status']=='QUARANTINE_REQUIRED'
    with pytest.raises(FileExistsError):controller.run_simulated(fd,c,*assets,broken)


@pytest.mark.parametrize('damage',['truncated','extra','bad_mode','symlink','hardlink','binding','live','status','destroy'])
def test_controller_bad_record(c,assets,directory,damage):
    fd,path=directory;controller.run_simulated(fd,c,*assets,lambda *a:(observation(evidence(c)),True))
    f=path/controller._name(c);raw=f.read_bytes()
    if damage=='truncated':f.write_bytes(raw[:-1])
    elif damage=='extra':f.write_bytes(raw+b'\n')
    elif damage=='bad_mode':f.chmod(0o644)
    elif damage=='symlink':f.rename(path/'other');f.symlink_to(path/'other')
    elif damage=='hardlink':os.link(f,path/'other')
    elif damage=='binding':f.write_bytes(raw.replace(c.digest.encode(),b'0'*64))
    elif damage=='live':f.write_bytes(raw.replace(b'"live_enabled":false',b'"live_enabled":true'))
    elif damage=='status':f.write_bytes(raw.replace(b'SIMULATED_ACCEPTABLE',b'LIVE_ACCEPTABLE'))
    else:f.write_bytes(raw.replace(b'"simulated_destruction":true',b'"simulated_destruction":false'))
    assert controller.recover(fd,c)['status']=='QUARANTINE_REQUIRED'


def test_controller_no_destroy(c,assets,directory):
    fd,_=directory;r=controller.run_simulated(fd,c,*assets,lambda *a:(observation(evidence(c)),False))
    assert r['status']=='QUARANTINE_REQUIRED' and controller.recover(fd,c)==r


@pytest.fixture
def guest(monkeypatch):
    root=Path(__file__).resolve().parents[2]/'deployment/gentoo'
    monkeypatch.syspath_prepend(str(root))
    spec=importlib.util.spec_from_file_location('vm_guest_acceptance_test',root/'vm_guest_acceptance.py')
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod


@pytest.mark.parametrize('args',[['launcher'],['sender'],['root','3'],[],['root','2'],['root','99999999'],['anything']])
def test_guest_main_disabled(guest,args,monkeypatch):
    def unexpected(*a,**k):pytest.fail('Privileged action reached')
    monkeypatch.setattr(guest,'launcher',unexpected);monkeypatch.setattr(guest,'root_child',unexpected);monkeypatch.setattr(guest,'sender_child',unexpected)
    monkeypatch.setenv('SOFIA_GUEST_ACCEPTANCE','1')
    assert guest.main(args)==2


def test_guest_fault_hooks_are_ordered(guest,monkeypatch):
    calls=[]
    class Kernel:
        def mount_romfs(self,fd,target):calls.append(('mount',fd,target))
    vm=SimpleNamespace(Kernel=Kernel)
    root=SimpleNamespace(provision=lambda *a:vm.Kernel().mount_romfs(7,'fixed'))
    monkeypatch.setitem(sys.modules,'vm_mount_probe',vm);monkeypatch.setitem(sys.modules,'vm_provisioner_probe',root)
    def fault(kind):calls.append(('fault',kind));raise RuntimeError('simulated crash')
    monkeypatch.setattr(guest,'_fault',fault)
    with pytest.raises(RuntimeError):guest._provisioner('crash-before-mount')()
    assert calls==[('fault','before-mount')]
    calls.clear()
    with pytest.raises(RuntimeError):guest._provisioner('crash-after-first-mount')()
    assert calls==[('mount',7,'fixed'),('fault','after-first-mount')] and vm.Kernel is Kernel
    calls.clear();guest._provisioner('normal')();assert calls==[('mount',7,'fixed')]


@pytest.mark.parametrize('damage',['missing','changed','mode','link','hardlink'])
def test_controller_capture_must_revalidate(c,assets,directory,damage):
    fd,path=directory;controller.run_simulated(fd,c,*assets,lambda *a:(observation(evidence(c)),True))
    f=path/controller._capture_name(c)
    if damage=='missing':f.unlink()
    elif damage=='changed':f.write_bytes(f.read_bytes()+b'x')
    elif damage=='mode':f.chmod(0o644)
    elif damage=='link':f.rename(path/'other');f.symlink_to(path/'other')
    else:os.link(f,path/'other')
    assert controller.recover(fd,c)['status']=='QUARANTINE_REQUIRED'


def test_contract_cannot_bind_other_plan(c):
    d=c.data;d['ticket']['plan']='0'*64
    with pytest.raises(ProtocolError):v.VMContract(canonical(d))


def test_child_watchdog_closed_pipe_but_still_running():
    start=time.monotonic();p=subprocess.Popen([sys.executable,'-c','import os,time;os.close(1);time.sleep(10)'],stdout=subprocess.PIPE)
    o=v.supervise(p,started=start,end=start+0.2)
    assert o.timed_out and o.reaped and o.returncode==-signal.SIGKILL


@pytest.mark.skipif(os.geteuid()!=0,reason='Separate root/nonroot guest IPC harness; no mounts')
@pytest.mark.parametrize('case',['normal','disconnect'])
def test_real_guest_server_and_sender(guest,assets,case,monkeypatch):
    import tempfile
    import select
    from contextlib import contextmanager
    from sofia.integration.vm_provisioning_journal import JOURNAL
    # No /run changes. Root server and sender are actual separate processes.
    # The normal case receives simulated mount evidence; disconnect never mounts.
    c=v.contract(*assets,'0'*64,case=case,guest_seconds=15)
    with tempfile.TemporaryDirectory(prefix='sofia-vm-guest-test-',dir='/tmp') as tmp:
        base=Path(tmp);base.chmod(0o755);state=base/'state';state.mkdir(mode=0o700)
        channel=base/'socket';(state/'ticket.json').write_bytes(c.ticket.raw);(state/'ticket.json').chmod(0o400)
        env={'PATH':'/usr/bin:/bin','PYTHONDONTWRITEBYTECODE':'1',
             'PYTHONPATH':str(Path(__file__).resolve().parents[2]/'src')+':'+str(Path(guest.__file__).parent)}
        root_script='''import os,sys,contextlib
import vm_guest_acceptance as g
from sofia.integration.vm_provisioning import VMTicket
from sofia.integration.protocol import ProtocolError
from sofia.infrastructure.linux.filesystem import IsolationError
g.CHANNEL=sys.argv[1]
@contextlib.contextmanager
def lock():
    fd=os.open(sys.argv[2],os.O_RDONLY|os.O_DIRECTORY)
    try:yield fd
    finally:os.close(fd)
g.guest_lock=lock
def provision(plan,*args):
    if sys.argv[4]=='disconnect':raise AssertionError('Unexpected mount callback')
    return {'plan':plan.digest.value,'namespace':[1,2], 'mounts':[{'target':s[0],'id':i+1,'device':[7,i],'sha256':s[1],'manifest':s[3]} for i,s in enumerate(plan.specifications)], 'namespace_cleanup_observed':True,'loop_detach_observed':True,'execution_enabled':False}
g._provisioner=lambda case:provision
try:sys.exit(g.root_child(VMTicket(bytes.fromhex(sys.argv[3])),sys.argv[4],int(sys.argv[5])))
except (OSError,ValueError,EOFError,IsolationError):sys.exit(2)
'''
        sender_script='''import sys
import vm_guest_acceptance as g
from sofia.integration.vm_provisioning import VMTicket
g.CHANNEL=sys.argv[1]
sys.exit(g.sender_child(VMTicket(bytes.fromhex(sys.argv[2])),sys.argv[3]))
'''
        r,w=os.pipe2(os.O_CLOEXEC);children=[]
        try:
            try:
                root=subprocess.Popen([sys.executable,'-c',root_script,str(channel),str(state),c.ticket.raw.hex(),case,str(w)],env=env,pass_fds=(w,),stdout=subprocess.PIPE,stderr=subprocess.PIPE);children.append(root)
            finally:os.close(w)
            assert select.select([r],[],[],10)[0] and os.read(r,1)==b'R'
            sender=subprocess.Popen([sys.executable,'-c',sender_script,str(channel),c.ticket.raw.hex(),case],env=env,user=65534,group=65534,extra_groups=(),stdout=subprocess.PIPE,stderr=subprocess.PIPE);children.append(sender)
            for child in children:child.communicate(timeout=20)
            raw=v.guest_result(c.ticket,c.digest,case,root.returncode,sender.returncode,(state/JOURNAL).read_bytes(),'none')
            assert v.disposition(c,observation(raw),destruction_confirmed=True)['status']=='SYNTHETIC_EVIDENCE_ACCEPTABLE'
        finally:
            os.close(r)
            for child in children:
                if child.poll() is None:child.kill();child.wait()


@pytest.mark.parametrize('ready',[True,False])
def test_guest_launcher_process_contract(guest,c,monkeypatch,capsysbinary,ready):
    from sofia.integration.protocol import decode
    calls=[];made=[];killed=[]
    journal=base64.b64decode(decode(evidence(c))['journal'])
    class Child:
        def __init__(self,role):self.role=role;self.returncode=None
        def wait(self,timeout):self.returncode=0;return 0
        def poll(self):return self.returncode
        def kill(self):killed.append(self.role);self.returncode=-9
    def spawn(argv,**kw):
        role=argv[4];calls.append((argv,kw))
        if role=='root' and ready:os.write(kw['pass_fds'][0],b'R')
        return Child(role)
    monkeypatch.setattr(guest,'subprocess',SimpleNamespace(Popen=spawn,DEVNULL=subprocess.DEVNULL,TimeoutExpired=subprocess.TimeoutExpired))
    monkeypatch.setattr(guest,'_make_state',lambda ticket:made.append(ticket.raw))
    monkeypatch.setattr(guest,'_read_optional',lambda path,limit:b'' if path==guest.FAULT else journal)
    if ready:
        assert guest.launcher(c.ticket,'normal',c.digest)==0
        result=v.extract_result(capsysbinary.readouterr().out)
        assert v.disposition(c,observation(result),destruction_confirmed=True)['status']=='SYNTHETIC_EVIDENCE_ACCEPTABLE'
        assert calls[1][1]['user']==65534 and calls[1][1]['group']==65534 and calls[1][1]['extra_groups']==()
        assert 'user' not in calls[0][1] and len(calls[0][1]['pass_fds'])==1 and not killed
    else:
        with pytest.raises(ProtocolError):guest.launcher(c.ticket,'normal',c.digest)
        assert len(calls)==1 and killed==['root']
    assert made==[c.ticket.raw]


def test_controller_deadline_after_adapter(c,assets,directory,monkeypatch):
    fd,_=directory;clock=iter((256.0,256.0+c.data['host_seconds']+1.0))
    monkeypatch.setattr(controller,'time',SimpleNamespace(monotonic=lambda:next(clock)))
    r=controller.run_simulated(fd,c,*assets,lambda *a:(observation(evidence(c)),True))
    assert r['status']=='QUARANTINE_REQUIRED' and controller.recover(fd,c)==r
