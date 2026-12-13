"""Agent-side actual SQLite guard, outbox, claim and response-loss regression."""
import os
import sqlite3
from uuid import UUID,uuid4
import pytest
from sofia.domain import Digest, ActionKind, ProfilePayload, TaskState, ExecutionResult, Outcome
from sofia.adapters.outbound.storage import SQLiteUnitOfWork
from sofia.application.errors import LeaseConflict, PersistenceError
from sofia.integration import fence_sync
from sofia.integration.fence_sync import FenceCoordinator, expected_ack
from sofia.integration.job_contract import bind_pending_job, toolchain_manifest, JobBinding
from sofia.integration.protocol import ProtocolError
from sofia.adapters.outbound.development.manifest import canonical
from test_development_engine import Env, P, Q, S, BUILD

EPOCH=str(UUID(int=999))
ERR=(Exception,)


class Transport:
    """Inert contract simulation; no real API, command, or worker execution."""
    def __init__(self,env):
        self.env=env;self.calls=[];self.acks={};self.receipts={};self.fail=None
    def __call__(self,path,worker,op,args):
        assert not self.env.u.in_transaction
        self.calls.append((op,args.copy()))
        if op=='sync_fence_offline':
            ack=expected_ack(args);p,t=args['project'],args['fence']
            prior=self.acks.get(p)
            if prior and (t<prior['fence'] or (t==prior['fence'] and prior!=ack)):
                raise ProtocolError('Stale sync')
            self.acks[p]=ack
            if self.fail=='sync_lost':raise OSError('simulated lost ACK')
            if self.fail=='wrong_ack':return {**ack,'execution_enabled':True}
            return ack
        job=JobBinding.from_wire(args['job']);o=job.data
        if op=='inspect_synced_offline':
            if job.digest.value not in self.receipts:raise ProtocolError('unknown historical receipt')
            return self.receipts[job.digest.value]
        assert op=='admit_synced_offline' and self.acks[o['project']]['fence']==o['fence']
        assert job.digest.value not in self.receipts
        admitted=o['expires']-1
        receipt=Digest.canonical({'version':1,'epoch':o['epoch'],'job':job.digest.value,
            'fence':o['fence'],'admitted':admitted,'execution_enabled':False}).value
        data={'protocol':1,'status':'ADMITTED_OFFLINE','job':job.digest.value,'fence':o['fence'],
              'admitted':admitted,'receipt':receipt,'execution_enabled':False}
        physical=Digest.of(b'physical review fixture').value
        ack=self.acks[o['project']]
        proposal=Digest.canonical({'version':1,'job':job.digest.value,'physical_review':physical,
            'fence_ack':ack['receipt'],'execution_enabled':False}).value
        human=1001 if os.geteuid()!=1001 else 1002
        approval=fence_sync._approved_record(o['project'],o['fence'],human,proposal,admitted)
        data=fence_sync._record({'protocol':1,'status':'ADMITTED_SYNCED_OFFLINE','job':job.digest.value,
            'epoch':o['epoch'],'fence':o['fence'],'fence_ack':ack,'approval_ack':approval,
            'physical_review':physical,'admission':data,'execution_enabled':False})
        self.receipts[job.digest.value]=data
        if self.fail=='admit_lost':raise OSError('simulated lost receipt')
        if self.fail=='wrong_receipt':return {**data,'status':'PASS'}
        return data


@pytest.fixture
def coordinator(tmp_path,monkeypatch):
    if os.geteuid()==0:pytest.skip('coordinator requires nonroot')
    e=Env(tmp_path);transport=Transport(e);monkeypatch.setattr(fence_sync,'_rpc',transport)
    worker=2 if os.geteuid()!=2 else 3
    c=FenceCoordinator(e.u,'/tmp/offline-fixture.sock',worker,EPOCH)
    return e,c,transport


def test_guard_required(coordinator):
    e,c,t=coordinator
    with pytest.raises(LeaseConflict):c.synchronize(P.id)
    with pytest.raises(LeaseConflict):c.current_ack(P.id)
    assert t.calls==[]


def test_pending_ack_and_explicit_recovery(coordinator):
    e,c,t=coordinator
    with e.u.project_guard(P.id):
        t.fail='sync_lost'
        with pytest.raises(OSError):c.synchronize(P.id)
        assert len(t.calls)==1
        with e.u.transaction():
            row=e.u._run('SELECT request_id,ack FROM fence_sync WHERE project=?',(str(P.id),)).fetchone()
            assert row==(t.calls[0][1]['request_id'],None)
        with pytest.raises(ProtocolError):c.current_ack(P.id)
        t.fail=None; ack=c.synchronize(P.id)
        assert t.calls[0]==t.calls[1] and c.current_ack(P.id)==ack
        assert c.synchronize(P.id)==ack
    with pytest.raises(LeaseConflict):c.current_ack(P.id)


def test_recovery_after_guard_loss(coordinator):
    e,c,t=coordinator
    with e.u.project_guard(P.id):
        t.fail='sync_lost'
        with pytest.raises(OSError):c.synchronize(P.id)
        old=t.calls[-1][1]
    e.bind(SQLiteUnitOfWork(e.u.directory));c=FenceCoordinator(e.u,c.path,c.worker_uid,c.epoch)
    with e.u.project_guard(P.id):
        with pytest.raises(ProtocolError):c.current_ack(P.id)
        t.fail=None; ack=c.synchronize(P.id)
        assert ack['fence']>old['fence'] and ack['request_id']!=old['request_id']
    with e.u.transaction():
        rows=e.u._run('SELECT token,ack FROM fence_sync WHERE project=? ORDER BY token',(str(P.id),)).fetchall()
        assert rows[0]==(old['fence'],None) and rows[1]==(ack['fence'],canonical(ack))


def test_wrong_ack_and_worker_binding(coordinator):
    e,c,t=coordinator
    with e.u.project_guard(P.id):
        t.fail='wrong_ack'
        with pytest.raises(ProtocolError):c.synchronize(P.id)
        with pytest.raises(ProtocolError):c.current_ack(P.id)
        t.fail=None
        changed=FenceCoordinator(e.u,c.path,c.worker_uid,str(UUID(int=111)))
        with pytest.raises(ProtocolError):changed.synchronize(P.id)
        ack=c.synchronize(P.id)
        with e.u.transaction():e.u._run('UPDATE fence_sync SET ack=? WHERE project=?',(b'{}',str(P.id)))
        with pytest.raises(ProtocolError):c.current_ack(P.id)
        with pytest.raises(ProtocolError):c.synchronize(P.id)


def test_revoke_new_guard(coordinator):
    e,c,t=coordinator
    first=c.revoke(P.id); second=c.revoke(P.id)
    assert second['fence']>first['fence']
    other=c.revoke(Q.id);assert other['project']==str(Q.id)
    assert all(op=='sync_fence_offline' for op,_ in t.calls)


def test_ack_transaction_rollback(coordinator):
    e,c,t=coordinator
    with e.u.transaction():e.u._run("CREATE TRIGGER reject_ack BEFORE UPDATE ON fence_sync BEGIN SELECT RAISE(ABORT,'test'); END",())
    with e.u.project_guard(P.id):
        with pytest.raises(PersistenceError):c.synchronize(P.id)
        with e.u.transaction():
            assert e.u._run('SELECT ack FROM fence_sync',()).fetchone()==(None,)
            e.u._run('DROP TRIGGER reject_ack',())
        assert c.synchronize(P.id)==expected_ack(t.calls[-1][1]) and t.calls[0]==t.calls[1]


def test_agent_quota(coordinator,monkeypatch):
    e,c,t=coordinator
    monkeypatch.setattr(fence_sync,'MAX_CLAIMS',1)
    c.revoke(P.id)
    with pytest.raises(ProtocolError):c.revoke(P.id)
    assert len(t.calls)==1


def test_no_root_or_same_identity(coordinator):
    e,c,t=coordinator
    with pytest.raises(ProtocolError):FenceCoordinator(e.u,c.path,os.geteuid(),EPOCH)
    with pytest.raises(ProtocolError):FenceCoordinator(e.u,'relative',c.worker_uid,EPOCH)


def _pending(e,handler):
    a=e.make(ActionKind.BUILD,ProfilePayload(BUILD.profile,BUILD.digest));e.w.pin(S,a)
    assert e.app.development.step(S,a.task_id).state is TaskState.WAITING_APPROVAL
    approval=e.app.approvals.grant(S,a.task_id,a.id)
    tc=toolchain_manifest(BUILD.argv,Digest.of(b'rootfs descriptor'),Digest.of(b'executable descriptor'))
    seen=[]
    class CaptureOnly:
        def start(self,spec):
            job,raw,sandbox=bind_pending_job(e.w,spec,EPOCH,tc)
            seen.append((job,spec))
            handler(job,spec,tc)
            return ExecutionResult(a.id,Outcome.SKIP,Digest.of(b'offline admission only'))
    e.app.development.runner=CaptureOnly()
    result=e.app.development.step(S,a.task_id,approval.id)
    assert len(seen)==1
    return a,result,seen[0]


@pytest.mark.parametrize('mode',['success','admit_lost','wrong_receipt'])
def test_pending_intent_and_admission_recovery(coordinator,mode):
    e,c,t=coordinator;seen=[]
    def run(job,spec,tc):
        with pytest.raises(ProtocolError):c.admit(job,e.w,spec,tc)
        c.synchronize(P.id)
        wrong=JobBinding.from_wire({**job.data,'revision':job.data['revision']+1})
        with pytest.raises(ProtocolError):c.admit(wrong,e.w,spec,tc)
        if mode!='success':t.fail=mode
        if mode=='success':seen.append(c.admit(job,e.w,spec,tc))
        else:
            with pytest.raises((ProtocolError,OSError)):c.admit(job,e.w,spec,tc)
        t.fail=None
        # Even with an active guard, no second admission may be sent.
        with pytest.raises(Exception):c.admit(job,e.w,spec,tc)
        assert len([op for op,_ in t.calls if op=='admit_synced_offline'])==1
    a,result,(job,spec)=_pending(e,run)
    assert result.results[0].outcome is Outcome.SKIP # fixture returns SKIP, never admission PASS
    with e.u.transaction():
        assert e.u._run('SELECT action,job FROM fence_admissions',()).fetchone()==(str(a.id),job.digest.value)
        assert e.u._run('SELECT count(*) FROM dispatch_claims WHERE action=?',(str(a.id),)).fetchone()==(1,)
    c.revoke(P.id)
    e.bind(SQLiteUnitOfWork(e.u.directory));c=FenceCoordinator(e.u,c.path,c.worker_uid,EPOCH)
    receipt=c.historical_receipt(job)
    assert receipt['execution_enabled'] is False
    assert receipt==t.receipts[job.digest.value]
    assert len([op for op,_ in t.calls if op=='inspect_synced_offline'])==(0 if mode=='success' else 1)
    assert c.historical_receipt(job)==receipt
    assert len([op for op,_ in t.calls if op=='admit_synced_offline'])==1


def test_no_historical_lookup_without_claim(coordinator):
    e,c,t=coordinator
    def run(job,spec,tc):
        c.synchronize(P.id)
        with pytest.raises(ProtocolError):c.historical_receipt(job)
    _pending(e,run)
    assert not any(op=='inspect_synced_offline' for op,_ in t.calls)


def test_agent_v5_migration(tmp_path):
    from sofia.adapters.outbound.storage.schema import APP_ID,MIGRATIONS,checksum
    d=tmp_path/'state';d.mkdir(mode=0o700);path=d/'state.sqlite3'
    with sqlite3.connect(path) as con:
        con.execute('CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, checksum TEXT NOT NULL)')
        for i,m in enumerate(MIGRATIONS[:5],1):
            for sql in m:con.execute(sql)
            con.execute('INSERT INTO schema_migrations VALUES(?,?)',(i,checksum(m)))
        con.execute(f'PRAGMA application_id={APP_ID}');con.execute('PRAGMA user_version=5')
        con.execute('INSERT INTO rpc_claims VALUES(?,?)',(123,'a'*32))
    path.chmod(0o600);u=SQLiteUnitOfWork(d)
    with u.transaction():
        assert u._run('PRAGMA user_version',()).fetchone()==(6,)
        assert u._run('SELECT count(*) FROM rpc_claims',()).fetchone()==(1,)
        assert u._run('SELECT count(*) FROM fence_sync',()).fetchone()==(0,)
        assert u._run('SELECT count(*) FROM fence_admissions',()).fetchone()==(0,)


@pytest.mark.parametrize('image_mode',[False,True],ids=['legacy','verified-images'])
def test_real_three_uid_sync_end_to_end(image_mode):
    """Root only drops fixture subprocess privileges; all services are nonroot.

    Actual SQLite agent guard + pending Intent, separate worker ledger, actual
    SO_PEERCRED operator. Inert bytes only; no job/tool/API ever runs.
    """
    import json,select,subprocess,sys,tempfile,time
    from pathlib import Path
    if os.geteuid()!=0:pytest.skip('three-UID harness needs root to drop privileges')
    root=Path(__file__).resolve().parents[2];agent,worker,human,provisioner,gid=65534,2,1,3,65534
    env=dict(os.environ,PYTHONPATH=os.pathsep.join(map(str,(root/'src',root/'tests/integration'))),PYTHONDONTWRITEBYTECODE='1')
    with tempfile.TemporaryDirectory(prefix='sofia-fence-e2e-') as name:
        p=Path(name);p.chmod(0o755)
        for folder,uid,mode in [('state',worker,0o700),('run',worker,0o750),('agent',agent,0o700),('shared',agent,0o755),('provisioner',provisioner,0o750)]:
            d=p/folder;d.mkdir();os.chown(d,uid,gid);d.chmod(mode)
        d=p/'provisioner/journal';d.mkdir();os.chown(d,provisioner,gid);d.chmod(0o700)
        (p/'approval').mkdir(mode=0o755)
        r=p/'rootfs';r.mkdir(mode=0o755);h=p/'launchers';h.mkdir(mode=0o755)
        for f in ('input','work','dev','proc'):(r/f).mkdir(mode=0o755)
        for parent,rel,data,mode in [(r,'usr/bin/make',b'INERT make',0o755),(r,'usr/bin/python3',b'INERT python',0o755),
            (r,'opt/sofia/worker_entry.py',b'# inert fixture',0o644),(r,'usr/lib/libfixture.so',b'INERT lib',0o644),
            (h,'bwrap',b'INERT bwrap',0o755),(h,'python3',b'INERT launcher',0o755)]:
            path=parent/rel;path.parent.mkdir(parents=True,exist_ok=True,mode=0o755);path.write_bytes(data);path.chmod(mode)
        server='''from pathlib import Path
import sys
from sofia.integration.job_ledger import AdmissionLedger
from sofia.integration.fence_sync import WorkerFenceService
from sofia.integration.fence_ipc import serve_fences
p=Path(sys.argv[1]);epoch=sys.argv[2];project=sys.argv[3];new=sys.argv[4]=='yes'
l=AdmissionLedger(p/'state',65534,epoch,initialize=new);s=WorkerFenceService(l)
if new:s.register_project(project,1,require_images=sys.argv[5]=='yes')
serve_fences(p/'run/fence.sock',65534,s)
'''
        stage_code='''from pathlib import Path
from contextlib import ExitStack
import sys,os
from sofia.domain import Digest
from sofia.infrastructure.linux.sealed_tree import capture_tree
from sofia.infrastructure.linux.sandbox import WorkerConfig
from sofia.integration.materialization import seal_virtual_snapshot
from sofia.integration.job_contract import JobBinding
from sofia.integration.job_ledger import AdmissionLedger
from sofia.integration.fence_sync import WorkerFenceService
p=Path(sys.argv[1]);q=p/'shared';job=JobBinding((q/'job').read_bytes());raw=(q/'snapshot').read_bytes()
l=AdmissionLedger(p/'state',65534,job.data['epoch']);s=WorkerFenceService(l)
with ExitStack() as stack:
 def capture(path):
  fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
  try:return stack.enter_context(capture_tree(fd,0))
  finally:os.close(fd)
 snap=stack.enter_context(seal_virtual_snapshot(raw,Digest.of(raw)));root=capture(p/'rootfs');launch=capture(p/'launchers')
 conf=WorkerConfig(65534,2,65534,Path('/var/lib/sofia/worker-images/reference'),Path('/var/lib/sofia/worker-inputs/reference'),Path('/sys/fs/cgroup/sofia'),snap.digest)
 from sofia.integration.image_contract import build_images
 images=stack.enter_context(build_images(snap,root,launch)) if sys.argv[2] in ('yes','pin','handoff') else None
 args=(job,raw,snap,root,launch,(q/'toolchain').read_bytes(),(q/'sandbox').read_bytes(),conf)
 if sys.argv[2]=='pin':
  with s.pin_approved_images(images,*args) as pinned:
   assert all(os.pread(fd,8,0)==b'-rom1fs-' for fd in pinned.fds)
   print('PINNED_OFFLINE')
 elif sys.argv[2]=='handoff':
  import socket
  from sofia.infrastructure.linux.fd_transport import prepare_socket
  from sofia.integration.fd_handoff import offer_approved
  with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as sock:
   prepare_socket(sock);sock.settimeout(8);sock.connect(str(p/'provisioner/fd.sock'))
   assert offer_approved(sock,3,s,images,*args,seconds=8)['status']=='OFFLINE_HANDOFF_CLOSED'
  print('HANDOFF_OFFLINE')
 else: print(s.stage_physical(*args,images=images))
'''
        provisioner_code='''from pathlib import Path
from contextlib import ExitStack
import sys,os,socket,json
from sofia.domain import Digest
from sofia.infrastructure.linux.sealed_tree import capture_tree
from sofia.integration.materialization import seal_virtual_snapshot
from sofia.integration.mount_provisioner import MountPlan
from sofia.integration.fd_handoff import receive_offline
from sofia.integration.handoff_journal import HandoffJournal
from sofia.infrastructure.linux.fd_transport import prepare_socket
p=Path(sys.argv[1]);q=p/'shared'
raw=(q/'snapshot').read_bytes();plan=MountPlan((p/'approval/plan').read_bytes())
with ExitStack() as stack:
 def capture(path):
  fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
  try:return stack.enter_context(capture_tree(fd,0))
  finally:os.close(fd)
 trees=(stack.enter_context(seal_virtual_snapshot(raw,Digest.of(raw))),capture(p/'rootfs'),capture(p/'launchers'))
 listener=stack.enter_context(socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET));prepare_socket(listener);listener.settimeout(8)
 listener.bind(str(p/'provisioner/fd.sock'));os.chmod(p/'provisioner/fd.sock',0o660);listener.listen(1);print('READY',flush=True)
 connection,_=listener.accept();result=receive_offline(connection,2,plan,trees,HandoffJournal(p/'provisioner/journal'),seconds=8)
 assert result['status']=='RELEASED' and result['verified'] and result['receiver_fds_closed'];print(json.dumps(result),flush=True)
'''
        agent_code='''import sys,os,json
from pathlib import Path
from datetime import datetime,timezone
from sofia.domain import ActionKind,ProfilePayload,Outcome,ExecutionResult,Digest,TaskState
from sofia.integration import fence_sync
from sofia.integration.fence_sync import FenceCoordinator
from sofia.integration.job_contract import bind_pending_job
from sofia.integration.materialization import physical_toolchain
from sofia.infrastructure.linux.sealed_tree import capture_tree
from test_development_engine import Env,P,S,BUILD
p=Path(sys.argv[1]);epoch=sys.argv[2];q=p/'shared';e=Env(p/'agent');e.clock.value=datetime.now(timezone.utc)
coord=FenceCoordinator(e.u,p/'run/fence.sock',2,epoch)
fd=os.open(p/'rootfs',os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
try:
 with capture_tree(fd,0) as root:tc=physical_toolchain(BUILD.argv,root)
finally:os.close(fd)
a=e.make(ActionKind.BUILD,ProfilePayload(BUILD.profile,BUILD.digest));e.w.pin(S,a)
assert e.app.development.step(S,a.task_id).state is TaskState.WAITING_APPROVAL
approval=e.app.approvals.grant(S,a.task_id,a.id)
original=fence_sync._rpc;lost=set()
def transport(path,uid,op,args):
 result=original(path,uid,op,args)
 if op in ('sync_fence_offline','admit_synced_offline') and op not in lost:
  lost.add(op);raise OSError('injected loss AFTER real IPC result')
 return result
fence_sync._rpc=transport
class CaptureOnly:
 def start(self,spec):
  j,raw,sb=bind_pending_job(e.w,spec,epoch,tc)
  try:coord.synchronize(P.id);raise AssertionError('Expected lost sync ACK')
  except OSError:pass
  try:coord.current_ack(P.id);raise AssertionError('Unconfirmed ACK')
  except fence_sync.ProtocolError:pass
  ack=coord.synchronize(P.id)
  for n,b in [('job',j.raw),('snapshot',raw),('toolchain',tc),('sandbox',sb)]:
   path=q/n;path.write_bytes(b);path.chmod(0o644)
  print('READY',flush=True)
  assert sys.stdin.readline().strip()=='approved'
  try:coord.admit(j,e.w,spec,tc);raise AssertionError('Expected lost admission reply')
  except OSError:pass
  receipt=coord.historical_receipt(j);assert receipt['status']=='ADMITTED_SYNCED_OFFLINE'
  print(json.dumps(receipt),flush=True)
  return ExecutionResult(a.id,Outcome.SKIP,Digest.of(b'offline fixture'))
e.app.development.runner=CaptureOnly();t=e.app.development.step(S,a.task_id,approval.id)
assert t.results[0].outcome is Outcome.SKIP and len(lost)==2
'''
        client='''from pathlib import Path
import sys,json
from sofia.integration.job_contract import JobBinding
from sofia.integration.fence_ipc import operator_review,operator_approve
from sofia.integration.rpc import call
from sofia.integration.fence_sync import FenceCoordinator
from sofia.adapters.outbound.storage import SQLiteUnitOfWork
from sofia.domain import ProjectId
from uuid import UUID,uuid4
p=Path(sys.argv[1]);j=JobBinding((p/'shared/job').read_bytes());o=j.data;path=p/'run/fence.sock';mode=sys.argv[2]
try:
 if mode=='review':r=operator_review(path,2,o['project'],o['fence'])
 elif mode=='approve':r=operator_approve(path,2,o['project'],o['fence'],sys.argv[3])
 elif mode=='revoke':
  c=FenceCoordinator(SQLiteUnitOfWork(p/'agent/state'),path,2,o['epoch']);r=c.revoke(ProjectId(UUID(o['project'])))
 elif mode=='historical':
  c=FenceCoordinator(SQLiteUnitOfWork(p/'agent/state'),path,2,o['epoch']);r=c.historical_receipt(j)
 else:r=call(path,2,{'version':1,'nonce':uuid4().hex,'operation':mode,'args':{'job':o}})
 print(json.dumps(r))
except Exception:sys.exit(2)
'''
        def spawn(code,uid,*args,**kwargs):
            return subprocess.Popen([sys.executable,'-c',code,str(p),*args],user=uid,group=gid,extra_groups=[],env=env,**kwargs)
        def run(code,uid,*args):
            return subprocess.run([sys.executable,'-c',code,str(p),*args],user=uid,group=gid,extra_groups=[],env=env,capture_output=True,text=True,timeout=12)
        def start(new):
            proc=spawn(server,worker,EPOCH,str(P.id),'yes' if new else 'no','yes' if image_mode else 'no',stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
            try:
                deadline=time.monotonic()+8
                while not (p/'run/fence.sock').exists():
                    assert proc.poll() is None,proc.stderr.read().decode() if proc.poll() is not None else ''
                    assert time.monotonic()<deadline;time.sleep(.02)
                return proc
            except BaseException:
                proc.kill();proc.communicate(timeout=5);raise
        def stop(proc):
            if proc.poll() is None:proc.terminate()
            proc.communicate(timeout=5)
            (p/'run/fence.sock').unlink(missing_ok=True)
        svc=start(True); ap=None
        try:
            ap=spawn(agent_code,agent,EPOCH,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            assert select.select([ap.stdout],[],[],12)[0], 'agent readiness timeout'
            assert ap.stdout.readline().strip()=='READY'
            staged=run(stage_code,worker,'yes' if image_mode else 'no');assert staged.returncode==0,staged.stderr
            digest=staged.stdout.strip()
            assert run(client,agent,'review').returncode==2
            assert run(client,agent,'approve',digest).returncode==2
            assert run(client,3,'review').returncode==2
            review=run(client,human,'review');assert review.returncode==0,review.stderr
            review_data=json.loads(review.stdout);assert review_data['proposal']==digest
            assert ('image_attestation' in review_data['physical_review']) is image_mode
            assert run(client,human,'approve','b'*64).returncode==2
            approved=run(client,human,'approve',digest);assert approved.returncode==0,approved.stderr
            ack=json.loads(approved.stdout);assert ack['human_uid']==human
            assert json.loads(run(client,human,'approve',digest).stdout)==ack
            if image_mode:
                pinned=run(stage_code,worker,'pin');assert pinned.returncode==0,pinned.stderr
                assert pinned.stdout.strip()=='PINNED_OFFLINE'
                # Independent root-owned plan derived from the exact human-reviewed
                # data, not from an offer supplied by the worker over SCM_RIGHTS.
                from sofia.integration.materialization import PhysicalReview
                from sofia.integration.mount_provisioner import prepare_mount_plan
                plan=prepare_mount_plan(PhysicalReview(canonical(review_data['physical_review'])))
                planfile=p/'approval/plan';planfile.write_bytes(plan.raw);planfile.chmod(0o444)
                receiver=spawn(provisioner_code,provisioner,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
                try:
                    assert select.select([receiver.stdout],[],[],8)[0] and receiver.stdout.readline().strip()=='READY'
                    offered=run(stage_code,worker,'handoff');assert offered.returncode==0,offered.stderr
                    assert offered.stdout.strip()=='HANDOFF_OFFLINE'
                    result,err=receiver.communicate(timeout=10);assert receiver.returncode==0,err
                    observed=json.loads(result);assert observed['plan']==plan.digest.value and observed['verified']
                    assert observed['receiver_fds_closed'] and observed['execution_enabled'] is False
                finally:
                    if receiver.poll() is None:receiver.kill();receiver.communicate(timeout=5)

            assert json.loads(run(client,human,'admit_synced_offline').stdout)['error']=='OPERATION_DISABLED'
            assert json.loads(run(client,agent,'execute').stdout)['error']=='OPERATION_DISABLED'
            out,err=ap.communicate('approved\n',timeout=12);assert ap.returncode==0,err
            receipt=json.loads(out);assert receipt['status']=='ADMITTED_SYNCED_OFFLINE' and receipt['approval_ack']==ack
            assert receipt['execution_enabled'] is False
        finally:
            if ap is not None and ap.poll() is None:ap.kill();ap.communicate(timeout=5)
            stop(svc)
        svc=start(False)
        try:
            assert json.loads(run(client,agent,'historical').stdout)==receipt
            assert json.loads(run(client,agent,'inspect_synced_offline').stdout)['data']==receipt
            assert json.loads(run(client,agent,'admit_synced_offline').stdout)['error']=='FENCE_REQUEST_REJECTED'
            rev=run(client,agent,'revoke');assert rev.returncode==0,rev.stderr
            assert json.loads(rev.stdout)['fence']>receipt['fence']
            assert run(client,human,'approve',digest).returncode==2
            assert json.loads(run(client,agent,'inspect_synced_offline').stdout)['data']==receipt
        finally:stop(svc)
