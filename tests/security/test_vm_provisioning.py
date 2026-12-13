"""Synthetic integration only: no privileged kernel mount or loop calls."""
from contextlib import ExitStack
import importlib.util
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import threading
from types import SimpleNamespace
import pytest
from sofia.adapters.outbound.development.manifest import canonical
from sofia.infrastructure.linux import fd_transport as t
from sofia.infrastructure.linux.filesystem import IsolationError
from sofia.infrastructure.linux.mount_inspection import MountReceipt
from sofia.integration import vm_provisioning as p
from sofia.integration import vm_provisioning_journal as j
from sofia.integration.fd_handoff import packet,deadline
from sofia.integration.protocol import ProtocolError,decode
from sofia.integration.mount_provisioner import MountPlan

ERR=(ValueError,OSError,IsolationError,EOFError)
DEPLOY=Path(__file__).resolve().parents[2]/'deployment/gentoo'


@pytest.fixture
def setup():
    with p.fixtures() as (plan,trees,images):
        yield plan,trees,images,p.make_ticket('a'*32,'b'*32,plan,65534,5)


def observation(plan):
    return {'plan':plan.digest.value,'namespace':[1,2],
            'mounts':[{'target':s[0],'id':i+10,'device':[7,i+1],'sha256':s[1],'manifest':s[3]}
                       for i,s in enumerate(plan.specifications)],
            'namespace_cleanup_observed':True,'loop_detach_observed':True,'execution_enabled':False}


@pytest.mark.parametrize('key,value',[('version',True),('version',2),('vm','bad'),('challenge','x'*32),
    ('plan','bad'),('sender_uid',0),('sender_uid',True),('sender_uid',2**32-1),('seconds',0),('seconds',121),
    ('synthetic_only',False),('execution_enabled',True),('extra',1)])
def test_ticket_reject(setup,key,value):
    *_,ticket=setup;data=ticket.data;data[key]=value
    with pytest.raises(ProtocolError):p.VMTicket(canonical(data))


def test_fixtures_reproducible(setup):
    plan,_,_,ticket=setup
    with p.fixtures() as (other,_,_):assert other.raw==plan.raw
    with pytest.raises(ProtocolError):p.VMTicket(ticket.raw+b' ')
    data=ticket.data;data['plan']='c'*64
    with pytest.raises(ProtocolError):p._bound(p.VMTicket(canonical(data)),plan)


@pytest.mark.parametrize('key,value',[('plan','c'*64),('namespace',[0,1]),('namespace',[True,1]),('namespace',[1]),
    ('namespace_cleanup_observed',False),('loop_detach_observed',False),('execution_enabled',True),('mounts',[])])
def test_observation_reject(setup,key,value):
    plan,*_,ticket=setup;o=observation(plan);o[key]=value
    with pytest.raises(ProtocolError):p.verify_receipt(p.receipt(ticket,o),ticket,plan)


@pytest.mark.parametrize('key,value',[('target','/etc'),('id',0),('id',True),('device',[8,1]),('device',[7,-1]),
    ('device',[7,2]),('id',11),('sha256','c'*64),('manifest','d'*64)])
def test_receipt_mount_reject(setup,key,value):
    plan,*_,ticket=setup;o=observation(plan);o['mounts'][0][key]=value
    with pytest.raises(ProtocolError):p.verify_receipt(p.receipt(ticket,o),ticket,plan)


@pytest.mark.parametrize('field,value',[('ticket','c'*64),('vm','c'*32),('challenge','c'*32),('status','OK'),('execution_enabled',True),('version',True)])
def test_receipt_binding(setup,field,value):
    plan,*_,ticket=setup;d=decode(p.receipt(ticket,observation(plan)));d[field]=value
    with pytest.raises(ProtocolError):p.verify_receipt(canonical(d),ticket,plan)


@pytest.mark.parametrize('elapsed,exited,destroyed,valid,ok',[(5,True,True,True,True),(5001,True,True,True,False),
    (5,False,True,True,False),(5,True,False,True,False),(5,True,True,False,False),(5000,True,True,True,True)])
def test_external_disposition(setup,elapsed,exited,destroyed,valid,ok):
    plan,*_,ticket=setup
    raw=p.receipt(ticket,observation(plan)) if valid else b'{}'
    result=p.external_disposition(ticket,plan,raw,elapsed_ms=elapsed,guest_exit_code=0 if exited else 2,vm_destroyed=destroyed)
    assert (result['status']=='VM_EVIDENCE_ACCEPTABLE')==ok
    assert result['action']==('NONE_VM_DISCARDED' if destroyed else 'DISCARD_VM') and not result['execution_enabled']


def journal_bytes(ticket,plan):
    return b'\n'.join(canonical(x) for x in (j._header(ticket),j._entry('VERIFIED'),j._entry('MOUNTING'),
                  j._entry('CLEANED',p.receipt(ticket,observation(plan)))))+b'\n'


@pytest.mark.parametrize('damage',['none','empty','short','extra','bad','ticket','receipt','order','noncanonical'])
def test_journal_recovery(setup,damage):
    plan,*_,ticket=setup;raw=journal_bytes(ticket,plan);lines=raw.splitlines()
    if damage=='empty':raw=b''
    if damage=='short':raw=b'\n'.join(lines[:3])+b'\n'
    if damage=='extra':raw+=b'{}\n'
    if damage=='bad':raw=b'bad\n'
    if damage=='ticket':raw=raw.replace(ticket.digest.encode(),b'e'*64)
    if damage=='receipt':raw=raw.replace(b'SYNTHETIC_VM_CLEANED',b'FORGED')
    if damage=='order':raw=b'\n'.join([lines[0],lines[2],lines[1],lines[3]])+b'\n'
    if damage=='noncanonical':raw=b' '+raw
    assert (j.recover_evidence(raw,ticket,plan) is not None)==(damage=='none')


def _cred(sock):return struct.unpack('=iII',sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))


@pytest.mark.parametrize('failure',[None,'offer','swapped','bad_fd','missing_release','release','provision','timeout','observation','journal'])
def test_transport_with_mocked_privilege(setup,monkeypatch,failure):
    plan,trees,images,ticket=setup;a,b=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
    t.prepare_socket(a);t.prepare_socket(b)
    monkeypatch.setattr(p,'authenticate_vm',lambda sock,*a,**k:_cred(sock))
    states=[];result=[];received=[];calls=[];errors=[]
    def record(state,raw=None):
        if failure=='journal' and state=='MOUNTING':raise OSError('simulated journal failure')
        states.append(state)
    def provision(pl,fds,ts,end):
        calls.append(True);received.extend(fds)
        assert pl.raw==plan.raw and all(os.fstat(fd).st_size==s[2] for fd,s in zip(fds,pl.specifications))
        if failure=='provision':raise IsolationError('simulated mount failure')
        if failure=='timeout':raise TimeoutError('simulated deadline')
        o=observation(pl)
        if failure=='observation':o['loop_detach_observed']=False
        return o
    def run():
        try:result.append(p.receive_images(b,ticket,plan,trees,record,provision))
        except ERR as exc:errors.append(exc)
    th=threading.Thread(target=run);th.start()
    try:
        with a,ExitStack() as stack:
            end=deadline(5);c=_cred(a);token=ticket.data['challenge']
            assert t.receive_packet(a,c,0,end)[0]==packet('challenge',plan,token)
            fds=[]
            for i,tree,s in zip(images,trees,plan.specifications):
                fd=i.duplicate_verified(tree,s[1]);stack.callback(os.close,fd);fds.append(fd)
            if failure=='swapped':fds.reverse()
            if failure=='bad_fd':
                fd=os.open('/dev/null',os.O_RDONLY);stack.callback(os.close,fd);fds[0]=fd
            t.send_packet(a,packet('offer',plan,'c'*32 if failure=='offer' else token),tuple(fds),end)
            if failure in ('offer','swapped','bad_fd'):pass
            else:
                assert t.receive_packet(a,c,0,end)[0]==packet('accepted',plan,token)
                if failure!='missing_release':
                    t.send_packet(a,packet('release',plan,'c'*32 if failure=='release' else token),(),end)
                    if failure is None:assert t.receive_packet(a,c,0,end)[0]==packet('closed',plan,token)
    finally:th.join(7)
    assert not th.is_alive()
    assert bool(result)==(failure is None)
    assert bool(errors)==(failure is not None)
    assert ('CLEANED' in states)==(failure is None)
    assert bool(calls)==(failure in (None,'provision','timeout','observation'))
    for fd in received:
        with pytest.raises(OSError):os.fstat(fd)


def test_real_wrong_role(setup):
    *_,ticket=setup;a,b=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
    with a,b,pytest.raises(ERR):p.authenticate_vm(a,ticket,receiver=False)


@pytest.fixture
def probe(monkeypatch):
    monkeypatch.syspath_prepend(str(DEPLOY))
    spec=importlib.util.spec_from_file_location('sofia_test_vm_provisioner',DEPLOY/'vm_provisioner_probe.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize('argv,flag',[([],None),(['bad','3'],'1'),(['--disposable-vm-fd-synthetic-only','2'],'1'),
    (['--disposable-vm-fd-synthetic-only','3'],None),(['--disposable-vm-fd-synthetic-only','3','extra'],'1'),
    (['--disposable-vm-fd-synthetic-only','-3'],'1')])
def test_gate(probe,monkeypatch,argv,flag):
    if flag is None:monkeypatch.delenv('SOFIA_FD_MOUNT_VM',raising=False)
    else:monkeypatch.setenv('SOFIA_FD_MOUNT_VM',flag)
    monkeypatch.setattr(probe,'guest_lock',lambda:pytest.fail('must not provision'))
    assert probe.main(argv)==2


def test_new_namespace_required(probe,setup,monkeypatch):
    plan,trees,images,_=setup;events=[]
    monkeypatch.setattr(probe.vm,'_check_staging',lambda:None)
    monkeypatch.setattr(probe.vm,'Kernel',lambda:SimpleNamespace(new_namespace=lambda:events.append('unshare'),private=lambda:pytest.fail('must not mount')))
    with ExitStack() as stack:
        fds=[]
        for tree,image,s in zip(trees,images,plan.specifications):
            fd=image.duplicate_verified(tree,s[1]);stack.callback(os.close,fd);fds.append(fd)
        with pytest.raises(IsolationError,match='separation'):probe.provision(plan,tuple(fds),trees,deadline(5))
    assert events==['unshare']


@pytest.mark.parametrize('failure',[None,'allocate','mount','inspect','detach','namespace_cleanup'])
def test_provision_simulated_kernel(probe,setup,monkeypatch,tmp_path,failure):
    plan,trees,images,_=setup;events=[];ns=[(1,1)]
    class Kernel:
        def new_namespace(self):ns[0]=(1,2);events.append('unshare')
        def private(self):events.append('private')
        def mount_romfs(self,fd,target):
            events.append(('mount',target))
            if failure=='mount':raise OSError('simulated mount')
        def unmount(self,target):events.append(('unmount',target))
    monkeypatch.setattr(probe.vm,'Kernel',Kernel)
    monkeypatch.setattr(probe.vm,'_check_staging',lambda:events.append('staging'))
    monkeypatch.setattr(probe.inspect,'namespace_id',lambda fd:ns[0])
    monkeypatch.setattr(probe.inspect,'_mountinfo',lambda:{})
    monkeypatch.setattr(probe.inspect,'verify_namespace',lambda *a:events.append('namespace'))
    def open_loop(fd,size,digest):
        events.append('allocate')
        if failure=='allocate':raise OSError('simulated allocate')
        n=os.open('/dev/null',os.O_RDONLY);return probe.vm.LoopHandle(n,'/fake',(7,n))
    monkeypatch.setattr(probe.vm,'_open_loop',open_loop)
    def detach(h):
        events.append('detach')
        if failure=='detach':raise IsolationError('simulated detach')
    monkeypatch.setattr(probe.vm,'_check_detached',detach)
    def inspect_mounts(*args):
        events.append('inspect')
        if failure=='inspect':raise IsolationError('simulated inspect')
        return (1,2),tuple(MountReceipt(s[0],i+10,(7,i+1),s[1],s[3]) for i,s in enumerate(plan.specifications))
    monkeypatch.setattr(probe.inspect,'inspect_mounts',inspect_mounts)
    def verify_cleanup(*a):
        events.append('cleanup')
        if failure=='namespace_cleanup':raise IsolationError('simulated cleanup')
    monkeypatch.setattr(probe.inspect,'verify_namespace_cleanup',verify_cleanup)
    class OSProxy:
        def __getattr__(self,k):return getattr(os,k)
        def open(self,path,*a,**k):return os.open(tmp_path if str(path).startswith('/run/sofia-mount-probe/') else path,*a,**k)
    monkeypatch.setattr(probe,'os',OSProxy())
    with ExitStack() as stack:
        fds=[]
        for tree,image,s in zip(trees,images,plan.specifications):
            fd=image.duplicate_verified(tree,s[1]);stack.callback(os.close,fd);fds.append(fd)
        if failure is None:
            result=probe.provision(plan,tuple(fds),trees,deadline(5));assert result['loop_detach_observed']
        else:
            with pytest.raises(ERR):probe.provision(plan,tuple(fds),trees,deadline(5))
    assert events.index('unshare')<events.index('private')<events.index('allocate')
    if failure in (None,'inspect','detach','namespace_cleanup'):
        assert [x[1] for x in events if type(x) is tuple and x[0]=='unmount']==[s[0] for s in reversed(plan.specifications)]
        assert events.count('detach')==3


@pytest.mark.skipif(os.geteuid()!=0,reason='Separate root harness: real root/nonroot credentials, no mounts')
def test_real_root_nonroot_synthetic_transport(tmp_path):
    import tempfile
    # root-owned private evidence, separate public test socket directory; no /run changes.
    with tempfile.TemporaryDirectory(prefix='sofia-vm-fd-test-',dir='/tmp') as tmp, p.fixtures() as (plan,trees,_):
        d=Path(tmp);d.chmod(0o755);path=d/'socket'
        ticket=p.make_ticket('a'*32,'b'*32,plan,65534,15)
        with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as listener:
            t.prepare_socket(listener);listener.bind(str(path));path.chmod(0o666);listener.listen(1);listener.settimeout(10)
            script='''import socket,sys\nfrom sofia.integration.vm_provisioning import VMTicket,send_synthetic\nfrom sofia.infrastructure.linux.fd_transport import prepare_socket\ns=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET);prepare_socket(s);s.connect(sys.argv[1]);print(send_synthetic(s,VMTicket(bytes.fromhex(sys.argv[2]))))'''
            child=subprocess.Popen([sys.executable,'-c',script,str(path),ticket.raw.hex()],user=65534,group=65534,extra_groups=(),
                env={**os.environ,'PYTHONPATH':str(DEPLOY.parents[1]/'src'),'PYTHONDONTWRITEBYTECODE':'1'},stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                conn,_=listener.accept();state=d/'state';state.mkdir(mode=0o700)
                fd=os.open(state,os.O_DIRECTORY|os.O_RDONLY)
                try:
                    (state/j.TICKET).write_bytes(ticket.raw);(state/j.TICKET).chmod(0o400)
                    assert j.load_ticket(fd)==ticket
                    with j.guest_journal(fd,ticket,plan) as record:
                        raw=p.receive_images(conn,ticket,plan,trees,record,lambda plan,*a:observation(plan))
                    assert j.recover_evidence((state/j.JOURNAL).read_bytes(),ticket,plan)==raw
                    with pytest.raises(FileExistsError):
                        with j.guest_journal(fd,ticket,plan):pass
                finally:os.close(fd)
                out,err=child.communicate(timeout=10);assert child.returncode==0,(out,err)
            finally:
                if child.poll() is None:child.kill();child.wait()


@pytest.mark.parametrize('code',[None,1,2,-9])
def test_exit_failure_requires_quarantine(setup,code):
    plan,*_,ticket=setup
    assert p.external_disposition(ticket,plan,p.receipt(ticket,observation(plan)),elapsed_ms=1,
        guest_exit_code=code,vm_destroyed=True)['status']=='QUARANTINE_REQUIRED'


@pytest.mark.parametrize('elapsed,code,destroyed',[(True,0,True),(-1,0,True),(1,False,True),(1,0,1)])
def test_host_observation_types(setup,elapsed,code,destroyed):
    plan,*_,ticket=setup
    with pytest.raises(ProtocolError):p.external_disposition(ticket,plan,b'{}',elapsed_ms=elapsed,
        guest_exit_code=code,vm_destroyed=destroyed)


def test_header_type_tampering(setup):
    plan,*_,ticket=setup;raw=journal_bytes(ticket,plan)
    assert j.recover_evidence(raw.replace(b'"version":1',b'"version":true',1),ticket,plan) is None


def test_reject_arbitrary_plan_before_kernel(probe,setup,monkeypatch):
    plan,trees,images,_=setup;d=plan.data;d['job']='a'*64
    monkeypatch.setattr(probe.vm,'_check_staging',lambda:pytest.fail('must not provision arbitrary plan'))
    with pytest.raises(IsolationError,match='synthetic plan'):
        probe.provision(MountPlan(canonical(d)),(),trees,deadline(5))


def test_root_gate_not_disabled_by_ticket(monkeypatch,setup):
    plan,*_,ticket=setup
    class OSProxy:
        def __getattr__(self,key):return getattr(os,key)
        def getuid(self):return 1000
        def geteuid(self):return 1000
    monkeypatch.setattr(j,'os',OSProxy())
    with pytest.raises(ProtocolError):
        with j.guest_lock():pass
    with pytest.raises(ProtocolError):j.load_ticket(-1)
    with pytest.raises(ProtocolError):
        with j.guest_journal(-1,ticket,plan):pass


@pytest.mark.skipif(os.geteuid()!=0,reason='Separate root journal/lock harness, temporary directories only')
def test_root_journal_lock_and_ticket_negatives(setup,tmp_path,monkeypatch):
    plan,*_,ticket=setup
    state=tmp_path/'sofia-provisioner';state.mkdir(mode=0o700)
    class OSProxy:
        def __getattr__(self,key):return getattr(os,key)
        def open(self,path,*a,**k):return os.open(tmp_path if path=='/run' else path,*a,**k)
    monkeypatch.setattr(j,'os',OSProxy())
    with j.guest_lock() as fd:
        with pytest.raises(BlockingIOError):
            with j.guest_lock():pass
        path=state/j.TICKET
        path.write_bytes(ticket.raw);path.chmod(0o600)
        with pytest.raises(ProtocolError):j.load_ticket(fd)
        path.chmod(0o400);assert j.load_ticket(fd)==ticket
        path.unlink();target=state/'other';target.write_bytes(ticket.raw);target.chmod(0o400)
        path.symlink_to(target)
        with pytest.raises(OSError):j.load_ticket(fd)
        path.unlink();os.link(target,path)
        with pytest.raises(ProtocolError):j.load_ticket(fd)
        path.unlink();target.unlink();path.write_bytes(ticket.raw+b' ');path.chmod(0o400)
        with pytest.raises(ProtocolError):j.load_ticket(fd)
        with pytest.raises(ProtocolError):
            with j.guest_journal(fd,ticket,plan) as record:
                record('PENDING');record('MOUNTING')
        assert j.recover_evidence((state/j.JOURNAL).read_bytes(),ticket,plan) is None
        with pytest.raises(FileExistsError):
            with j.guest_journal(fd,ticket,plan):pass
        a,b=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
        with a,b,pytest.raises(ProtocolError):p.authenticate_vm(a,ticket,receiver=True)
    state.chmod(0o755)
    with pytest.raises(ProtocolError):
        with j.guest_lock():pass


@pytest.mark.parametrize('case',['ok','busy','wrong_number','wrong_device','detach_failed','bad_control','bad_block','bad_number'])
def test_loop_allocation_no_foreign_detach(probe,monkeypatch,case):
    import errno
    import stat
    vm=probe.vm;events=[];opens=iter((10,11,12))
    class OSProxy:
        def __getattr__(self,key):return getattr(os,key)
        def open(self,path,*a,**k):events.append(('open',path));return next(opens)
        def close(self,fd):events.append(('close',fd))
        def fstat(self,fd):
            mode=stat.S_IFCHR if fd==10 else stat.S_IFBLK
            if (fd==10 and case=='bad_control') or (fd==11 and case=='bad_block'):mode=stat.S_IFREG
            return SimpleNamespace(st_mode=mode,st_rdev=os.makedev(10,237) if fd==10 else os.makedev(7,4))
    monkeypatch.setattr(vm,'os',OSProxy())
    def ioctl(fd,op,*args):
        events.append(('ioctl',op))
        if op==vm.LOOP_CTL_GET_FREE:return 4096 if case=='bad_number' else 4
        assert op==vm.LOOP_CONFIGURE
        if case=='busy':raise OSError(errno.EBUSY,'raced allocation')
        assert struct.unpack_from('=II',args[0])==(99,512)
        return 0
    monkeypatch.setattr(vm,'fcntl',SimpleNamespace(ioctl=ioctl))
    monkeypatch.setattr(vm.inspect,'verify_loop_fd',lambda *a:((7,5) if case=='wrong_device' else (7,4),SimpleNamespace(number=5 if case in ('wrong_number','detach_failed') else 4)))
    def detached(h):
        events.append(('detached',h.path))
        if case=='detach_failed':raise IsolationError('busy')
    monkeypatch.setattr(vm,'_check_detached',detached)
    if case=='ok':
        handle=vm._open_loop(99,1024,'a'*64);assert handle.fd==12 and handle.device==(7,4)
    else:
        with pytest.raises(ERR):vm._open_loop(99,1024,'a'*64)
    assert events.count(('ioctl',vm.LOOP_CONFIGURE))==(0 if case in ('bad_control','bad_block','bad_number') else 1)
    assert (('detached','/dev/loop4') in events)==(case in ('wrong_number','wrong_device','detach_failed'))
    if case=='busy':assert ('close',11) in events and ('close',10) in events and ('close',12) not in events
