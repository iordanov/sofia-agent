"""Real nonprivileged SCM_RIGHTS, seals and local journal; no mount or exec job."""
import array
from contextlib import ExitStack
import os
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
import pytest
from sofia.infrastructure.linux import fd_transport as t
from sofia.infrastructure.linux.filesystem import IsolationError
from sofia.integration import fd_handoff as h
from sofia.integration.handoff_journal import HandoffJournal, NAME
from sofia.integration.handoff_watchdog import supervise_child
from sofia.integration.image_contract import build_images, prepare_image_review
from sofia.integration.mount_provisioner import prepare_mount_plan
from sofia.integration.protocol import ProtocolError
from test_verified_images import image_service
from test_sealed_materialization import physical_ledger, bundle

ERR=(IsolationError,ProtocolError,OSError)


def pair():
    a,b=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
    t.prepare_socket(a);t.prepare_socket(b)
    return a,b


def cred(sock):
    return struct.unpack('=iII',sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))


def count_fds():
    return len(os.listdir('/proc/self/fd'))


@pytest.mark.parametrize('count',[0,3])
def test_real_packets(count):
    a,b=pair()
    with a,b,open('/dev/null','rb') as f:
        base=count_fds(); end=h.deadline(3)
        t.send_packet(a,b'abc',(f.fileno(),)*count,end)
        raw,fds=t.receive_packet(b,cred(b),count,end)
        try:
            assert raw==b'abc' and len(fds)==count and all(not os.get_inheritable(n) for n in fds)
        finally:t.close_fds(fds)
        assert count_fds()==base


@pytest.mark.parametrize('actual,expected',[(1,0),(1,3),(2,3),(3,0),(4,3),(20,3),(253,3)])
def test_ancillary_count_and_truncation(actual,expected):
    a,b=pair()
    with a,b,open('/dev/null','rb') as f:
        before=count_fds()
        a.sendmsg([b'x'],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[f.fileno()]*actual))])
        with pytest.raises(IsolationError):t.receive_packet(b,cred(b),expected,h.deadline(3))
        assert count_fds()==before


@pytest.mark.parametrize('size',[4097,8192])
def test_truncated_payload_closes_fds(size):
    a,b=pair()
    with a,b,open('/dev/null','rb') as f:
        before=count_fds()
        a.sendmsg([b'x'*size],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[f.fileno()]*3))])
        with pytest.raises(IsolationError):t.receive_packet(b,cred(b),3,h.deadline(3))
        assert count_fds()==before


def test_wrong_per_message_credentials_close_fds():
    a,b=pair()
    with a,b,open('/dev/null','rb') as f:
        base=count_fds();end=h.deadline(3)
        t.send_packet(a,b'x',(f.fileno(),)*3,end)
        pid,uid,gid=cred(b)
        with pytest.raises(IsolationError):t.receive_packet(b,(pid+1,uid,gid),3,end)
        assert count_fds()==base


def test_actual_eof():
    a,b=pair();a.close()
    with b,pytest.raises(EOFError):t.receive_packet(b,cred(b),3,h.deadline(3))


@pytest.mark.parametrize('seconds',[0,121,True,1.5,None])
def test_bad_deadline(seconds):
    with pytest.raises(ProtocolError):h.deadline(seconds)


def test_timeout():
    a,b=pair()
    with a,b,pytest.raises(TimeoutError):t.receive_packet(b,cred(b),0,time.monotonic()+.02)


@pytest.mark.parametrize('kind',[socket.SOCK_STREAM,socket.SOCK_DGRAM])
def test_wrong_socket(kind):
    with socket.socket(socket.AF_UNIX,kind) as s,pytest.raises(IsolationError):t.prepare_socket(s)


def test_same_uid_denied():
    a,b=pair()
    with a,b,pytest.raises(IsolationError):t.authenticate(a,os.geteuid())


def test_unconnected_denied():
    with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as s,pytest.raises(ERR):t.authenticate(s,123)


@pytest.fixture
def journal(tmp_path):
    if os.geteuid()==0:pytest.skip('journal must be non-root')
    d=tmp_path/'journal';d.mkdir(mode=0o700)
    return HandoffJournal(d)


def owner():return 12345 if os.geteuid()!=12345 else 12346


@pytest.mark.parametrize('state',['RELEASED','TIMEOUT','DISCONNECTED','REJECTED'])
def test_journal_terminal(journal,state):
    assert journal.recover()['status']=='NO_EVIDENCE'
    with journal.session('a'*64,'b'*32,owner()) as record:
        assert journal.recover()['status']=='QUARANTINE_REQUIRED'
        record('VERIFIED');record(state)
    assert journal.recover()=={'status':state,'cleanup_confirmed':True,'execution_enabled':False}
    with pytest.raises((FileExistsError,ProtocolError)):
        with journal.session('a'*64,'c'*32,owner()):pass


def test_journal_interruption(journal):
    with pytest.raises(RuntimeError):
        with journal.session('a'*64,'b'*32,owner()) as record:
            record('VERIFIED');raise RuntimeError('simulated crash')
    assert journal.recover()['status']=='QUARANTINE_REQUIRED'


@pytest.mark.parametrize('content',[b'',b'{}',b'{}\n',b'[]\n',b'x'*4097,b'{"state":"RELEASED"}\n'])
def test_corrupt_journal(journal,content):
    p=journal.directory/NAME;p.write_bytes(content);p.chmod(0o600)
    assert journal.recover()['status']=='QUARANTINE_REQUIRED'


def test_journal_link_denied(journal,tmp_path):
    p=tmp_path/'elsewhere';p.write_bytes(b'untouched');(journal.directory/NAME).symlink_to(p)
    with pytest.raises(ERR):journal.recover()
    with pytest.raises((FileExistsError,ProtocolError)):
        with journal.session('a'*64,'b'*32,owner()):pass
    assert p.read_bytes()==b'untouched'


def test_journal_mode_denied(journal):
    journal.directory.chmod(0o755)
    with pytest.raises(ProtocolError):journal.recover()


@pytest.mark.parametrize('state',['RELEASED','unknown','VERIFIED twice'])
def test_invalid_transition(journal,state):
    with pytest.raises(ProtocolError):
        with journal.session('a'*64,'b'*32,owner()) as record:
            if state=='VERIFIED twice':record('VERIFIED');record('VERIFIED')
            else:record(state)
    assert not journal.recover()['cleanup_confirmed']


def test_watchdog_child_timeout_and_real_crash(journal):
    # Inert child writes durable pending evidence, then waits. No external tool/job.
    code='''import sys,time
from sofia.integration.handoff_journal import HandoffJournal
with HandoffJournal(sys.argv[1]).session('a'*64,'b'*32,int(sys.argv[2])) as record:
 record('VERIFIED'); print('ready',flush=True);time.sleep(60)
'''
    env=dict(os.environ,PYTHONPATH=str(Path(__file__).resolve().parents[2]/'src'),PYTHONDONTWRITEBYTECODE='1')
    with subprocess.Popen([sys.executable,'-c',code,str(journal.directory),str(owner())],stdout=subprocess.PIPE,env=env) as child:
        try:
            import select
            assert select.select([child.stdout],[],[],3)[0] and child.stdout.readline()==b'ready\n'
            result=supervise_child(child,journal,'a'*64,'b'*32,seconds=1)
            assert result['status']=='QUARANTINE_REQUIRED' and result['child_reaped'] and result['timed_out']
            assert child.returncode==-9 and not result['journal']['cleanup_confirmed']
        finally:
            if child.poll() is None:child.kill();child.wait()


def test_watchdog_completed_child(journal):
    code="""import sys
from sofia.integration.handoff_journal import HandoffJournal
with HandoffJournal(sys.argv[1]).session('a'*64,'b'*32,int(sys.argv[2])) as record:
 record('VERIFIED');record('RELEASED')
"""
    env=dict(os.environ,PYTHONPATH=str(Path(__file__).resolve().parents[2]/'src'),PYTHONDONTWRITEBYTECODE='1')
    with subprocess.Popen([sys.executable,'-c',code,str(journal.directory),str(owner())],env=env) as child:
        assert supervise_child(child,journal,'a'*64,'b'*32,seconds=3)['status']=='OFFLINE_CHILD_CLOSED'
    with subprocess.Popen([sys.executable,'-c','pass']) as child:
        assert supervise_child(child,journal,'a'*64,'b'*32,seconds=3)['status']=='QUARANTINE_REQUIRED'



@pytest.mark.parametrize('mode',['success','revoked','disconnect','timeout','swap','duplicate','wrong_challenge','invalid_json','write_fd','extra_packet'])
def test_session_with_real_socket_and_current_approval(image_service,journal,monkeypatch,mode):
    # Same-UID socket fixture only: transport is real; UID policy separately tested
    # by the cross-UID harness. Never replace globally shared os functions.
    service,args,human=image_service; job=args[0]
    with build_images(*args[2:5]) as images:
        proposal=service.stage_physical(*args,images=images)
        service.approve(job.data['project'],job.data['fence'],proposal,human)
        plan=prepare_mount_plan(prepare_image_review(images,*args));trees=tuple(args[2:5])
        a,b=pair(); results=[]; errors=[]
        monkeypatch.setattr(h,'authenticate',lambda sock,uid:cred(sock))
        def receiver():
            try:results.append(h.receive_offline(b,owner(),plan,trees,journal,seconds=1 if mode=='timeout' else 5))
            except Exception as exc:errors.append(exc)
        th=threading.Thread(target=receiver);th.start()
        try:
            if mode=='success':
                assert h.offer_approved(a,owner(),service,images,*args)['status']=='OFFLINE_HANDOFF_CLOSED'
            elif mode=='revoked':
                from test_fence_synchronization import req
                original=h._read
                def read(sock,*params):
                    value=original(sock,*params)
                    if sock is a and params[2]=='accepted':service.synchronize(req(job,job.data['fence']+1))
                    return value
                monkeypatch.setattr(h,'_read',read)
                with pytest.raises(ProtocolError):h.offer_approved(a,owner(),service,images,*args)
            else:
                end=h.deadline(5); token=h._read(a,cred(a),end,'challenge',plan)
                with service.pin_approved_images(images,*args) as pins:
                    fds=pins.fds
                    if mode=='swap':fds=tuple(reversed(fds))
                    if mode=='duplicate':fds=(fds[0],)*3
                    if mode=='write_fd':fds=(images.snapshot._fd,*fds[1:])
                    raw=h.packet('offer',plan,'f'*32 if mode=='wrong_challenge' else token)
                    if mode=='invalid_json':raw=b'not JSON'
                    t.send_packet(a,raw,fds,end)
                    if mode in ('swap','duplicate','wrong_challenge','invalid_json','write_fd'):
                        pass
                    else:
                        h._read(a,cred(a),end,'accepted',plan,token)
                        if mode=='timeout':time.sleep(1.2)
                        elif mode=='extra_packet':t.send_packet(a,b'unknown',(),end)
        finally:
            a.close();th.join(7);assert not th.is_alive()
        r=journal.recover()
        if mode in ('swap','duplicate','wrong_challenge','invalid_json','write_fd','extra_packet'):
            assert errors and r['status']=='QUARANTINE_REQUIRED'
        else:
            assert not errors and results[0]['execution_enabled'] is False
            assert r['status']=={'success':'RELEASED','revoked':'DISCONNECTED','disconnect':'DISCONNECTED','timeout':'TIMEOUT'}[mode]


def test_delegated_socket_process_denied():
    a,b=pair()
    with a,b,open('/dev/null','rb') as f:
        code="""import array,socket,sys
with socket.socket(fileno=int(sys.argv[1])) as a:
 a.sendmsg([b'x'],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[int(sys.argv[2])]*3))])
"""
        child=subprocess.run([sys.executable,'-c',code,str(a.fileno()),str(f.fileno())],
                             pass_fds=(a.fileno(),f.fileno()),timeout=5)
        assert child.returncode==0
        before=count_fds()
        with pytest.raises(IsolationError):t.receive_packet(b,cred(b),3,h.deadline(3))
        assert count_fds()==before


@pytest.mark.parametrize('bad',[b'',b'a'*4097,'not bytes'])
def test_sender_packet_limits(bad):
    a,b=pair()
    with a,b,pytest.raises(IsolationError):t.send_packet(a,bad,(),h.deadline(3))


def test_actual_distinct_uid_handoff():
    """Two real nonroot UIDs; root harness only creates fixtures/drops credentials.

    The plan is synthetic and preconfigured independently in both processes.
    No privileged mount path, real job or persistent worker state is used here.
    """
    import tempfile,select
    if os.geteuid()!=0:pytest.skip('distinct-UID harness requires privilege drop')
    root=Path(__file__).resolve().parents[2];receiver,worker,gid=2,65534,65534
    env=dict(os.environ,PYTHONPATH=str(root/'src'),PYTHONDONTWRITEBYTECODE='1')
    common='''import os,sys,socket,json
from contextlib import ExitStack
from pathlib import Path
from sofia.infrastructure.linux.sealed_tree import seal_snapshot_files
from sofia.infrastructure.linux.romfs_image import build_romfs
from sofia.infrastructure.linux import fd_transport as t
from sofia.integration import fd_handoff as h
from sofia.integration.mount_provisioner import MountPlan,ROLES,VM_ROOT
from sofia.infrastructure.linux.mount_inspection import REQUIRED_FLAGS
from sofia.adapters.outbound.development.manifest import canonical
from sofia.integration.handoff_journal import HandoffJournal
p=Path(sys.argv[1]); role=sys.argv[2]
with ExitStack() as stack:
 trees=tuple(stack.enter_context(seal_snapshot_files({'fixture':r.encode()})) for r in ROLES)
 images=tuple(stack.enter_context(build_romfs(tree)) for tree in trees)
 records=[i.verify(tree) for i,tree in zip(images,trees)]
 plan=MountPlan(canonical({'version':1,'job':'a'*64,'review':'b'*64,'namespace':'distinct-recursively-private','format':'romfs','mount_flags':sorted(REQUIRED_FLAGS),'loop_flags':['read_only','autoclear'],'logical_sector_bytes':512,'mounts':[{'role':r,'target':VM_ROOT+'/'+r,'sha256':d['sha256'],'bytes':d['bytes'],'tree_manifest':d['tree_manifest']} for r,d in zip(ROLES,records)],'cleanup_order':list(reversed(ROLES)),'mount_performed':False,'execution_enabled':False}))
 sock=stack.enter_context(socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET));t.prepare_socket(sock);sock.settimeout(8)
 if role=='receiver':
  sock.bind(str(p/'run/handoff.sock'));os.chmod(p/'run/handoff.sock',0o660);sock.listen(1);print('READY',flush=True)
  connection,_=sock.accept(); result=h.receive_offline(connection,65534,plan,trees,HandoffJournal(p/'journal'),seconds=8)
  assert result['status']=='RELEASED' and result['receiver_fds_closed']; print(json.dumps(result),flush=True)
 else:
  sock.connect(str(p/'run/handoff.sock'));c=t.authenticate(sock,2);end=h.deadline(8)
  challenge=h._read(sock,c,end,'challenge',plan)
  pins=[]
  for i,tree,d in zip(images,trees,records):
   fd=i.duplicate_verified(tree,d['sha256']);stack.callback(os.close,fd);pins.append(fd)
  t.send_packet(sock,h.packet('offer',plan,challenge),tuple(pins),end)
  h._read(sock,c,end,'accepted',plan,challenge);t.send_packet(sock,h.packet('release',plan,challenge),(),end);h._read(sock,c,end,'closed',plan,challenge)
  print('CLOSED',flush=True)
'''
    with tempfile.TemporaryDirectory(prefix='sofia-fd-uid-') as name:
        p=Path(name);p.chmod(0o755)
        for folder,mode in [('run',0o750),('journal',0o700)]:
            d=p/folder;d.mkdir();os.chown(d,receiver,gid);d.chmod(mode)
        with subprocess.Popen([sys.executable,'-c',common,name,'receiver'],user=receiver,group=gid,extra_groups=[],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as server:
            try:
                assert select.select([server.stdout],[],[],8)[0] and server.stdout.readline()==b'READY\n'
                client=subprocess.run([sys.executable,'-c',common,name,'sender'],user=worker,group=gid,extra_groups=[],env=env,capture_output=True,timeout=12)
                assert client.returncode==0,client.stderr.decode()
                assert client.stdout==b'CLOSED\n'
                out,err=server.communicate(timeout=10)
                assert server.returncode==0,err.decode()
                assert b'"status": "RELEASED"' in out
                assert (p/'journal'/NAME).read_bytes().endswith(b'{"state":"RELEASED"}\n')
            finally:
                if server.poll() is None:server.kill();server.wait()


def test_automatic_pidfd_rejected_without_leak():
    a,b=pair()
    with a,b:
        try:b.setsockopt(socket.SOL_SOCKET,getattr(socket,'SO_PASSPIDFD',76),1)
        except OSError as exc:
            if exc.errno in (92,22):pytest.skip('kernel lacks SO_PASSPIDFD')
            raise
        before=count_fds();end=h.deadline(3)
        t.send_packet(a,b'x',(),end)
        with pytest.raises(IsolationError):t.receive_packet(b,cred(b),0,end)
        assert count_fds()==before


def test_no_agent_or_human_as_provisioner(image_service):
    service,args,human=image_service
    with build_images(*args[2:5]) as images:
        for uid in (service.ledger.agent_uid,human):
            a,b=pair()
            with b,pytest.raises(ProtocolError):h.offer_approved(a,uid,service,images,*args)
            assert a.fileno()==-1
