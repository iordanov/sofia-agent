"""Worker-side synchronization, independent approval and sealed mount inputs.

No subprocess is started by any worker protocol or mount preparation operation.
"""
from dataclasses import replace
import fcntl
import json
import os
import socket
import sqlite3
import tarfile
import threading
from pathlib import Path
from uuid import UUID,uuid4
import pytest
from sofia.domain import Digest
from sofia.infrastructure.linux.filesystem import IsolationError
from sofia.infrastructure.linux.mount_sources import archive_tree, prepare_archives, SealedArchive
from sofia.infrastructure.linux.sealed_tree import seal_snapshot_files, _SEALS
from sofia.infrastructure.linux.peer import PeerCredentials
from sofia.integration import fence_ipc
from sofia.integration.fence_sync import WorkerFenceService, expected_ack, check_ack
from sofia.integration.job_contract import JobBinding
from sofia.integration.job_ledger import AdmissionLedger
from sofia.integration.materialization import prepare_review, prepare_mount_sources
from sofia.integration.mount_contract import mount_preparation_record
from sofia.integration.protocol import ProtocolError, receive, send
from test_sealed_materialization import bundle, physical_ledger, capture, write

ERR=(ValueError,RuntimeError,sqlite3.Error)


def req(job,token=None,request_id=None):
    o=job.data
    return {'epoch':o['epoch'],'project':o['project'],'fence':o['fence'] if token is None else token,
            'request_id':request_id or uuid4().hex}


@pytest.fixture
def sync(physical_ledger):
    ledger,args=physical_ledger
    service=WorkerFenceService(ledger); job=args[0]
    human=next(i for i in (1001,1002,1003) if i not in (ledger.worker_uid,ledger.agent_uid))
    service.register_project(job.data['project'],human)
    return service,args,human


def reopen(service):
    l=service.ledger
    return WorkerFenceService(AdmissionLedger(l.directory,l.agent_uid,l.epoch))


def stage(sync):
    s,args,human=sync; j=args[0]; r=req(j)
    ack=s.synchronize(r); digest=s.stage_physical(*args)
    return j,r,ack,digest,human


def test_fence_ack_restart_idempotence(sync):
    s,args,_=sync; r=req(args[0]); ack=s.synchronize(r)
    assert ack==expected_ack(r) and check_ack(ack,r)==ack
    assert reopen(s).synchronize(r)==ack
    with pytest.raises(ProtocolError):s.synchronize({**r,'request_id':uuid4().hex})
    with s.ledger._transaction() as c:
        assert c.execute('SELECT count(*) FROM sync_acks').fetchone()==(1,)
        assert c.execute('SELECT job FROM fences').fetchone()==(None,)


@pytest.mark.parametrize('change',[{'epoch':str(UUID(int=4))},{'project':str(UUID(int=88))},
    {'fence':False},{'fence':0},{'request_id':'BAD'},{'extra':True}])
def test_bad_sync_request(sync,change):
    s,args,_=sync
    with pytest.raises(ERR):s.synchronize({**req(args[0]),**change})
    with s.ledger._transaction() as c:assert c.execute('SELECT count(*) FROM sync_acks').fetchone()==(0,)


@pytest.mark.parametrize('field,value',[('status','PASS'),('execution_enabled',True),('protocol',True),
    ('fence',7),('request_id','a'*32),('receipt','a'*64),('project',str(UUID(int=42)))])
def test_wrong_ack(sync,field,value):
    _,args,_=sync;r=req(args[0]);ack=expected_ack(r)
    with pytest.raises(ProtocolError):check_ack({**ack,field:value},r)


def test_review_approval_and_admit(sync):
    s,args,human=sync;j,r,ack,digest,_=stage(sync);p,t=j.data['project'],j.data['fence']
    assert s.stage_physical(*args)==digest
    review=s.review(p,t,human)
    assert review['proposal']==digest and review['job']==j.data and review['fence_ack']==ack
    assert review['physical_review']==json.loads(prepare_review(*args).raw)
    with pytest.raises(ProtocolError):s.admit(j)
    approved=s.approve(p,t,digest,human)
    assert approved['status']=='APPROVED_OFFLINE' and approved['execution_enabled'] is False
    s=reopen(s)
    assert s.approve(p,t,digest,human)==approved
    assert s.synchronize(r)==ack # exact refresh, does not revoke the current approved job
    receipt=s.admit(j); assert receipt['status']=='ADMITTED_SYNCED_OFFLINE' and receipt['execution_enabled'] is False
    assert reopen(s).inspect(j)==receipt
    with pytest.raises(ProtocolError):s.admit(j)
    assert s.approve(p,t,digest,human)==approved
    with s.ledger._transaction() as c:
        assert c.execute('SELECT count(*) FROM grants').fetchone()==(1,)
        assert c.execute('SELECT count(*) FROM physical_reviews').fetchone()==(1,)
        assert c.execute('SELECT count(*) FROM sync_approvals').fetchone()==(1,)


@pytest.mark.parametrize('who',['agent','worker','other'])
def test_wrong_approver(sync,who):
    s,_,human=sync;j,_,_,digest,_=stage(sync);p,t=j.data['project'],j.data['fence']
    uid={'agent':s.ledger.agent_uid,'worker':s.ledger.worker_uid,'other':human+10}[who]
    with pytest.raises(ProtocolError):s.review(p,t,uid)
    with pytest.raises(ProtocolError):s.approve(p,t,digest,uid)


def test_exact_digest_and_no_proposal_replacement(sync):
    s,args,human=sync;j,_,_,digest,_=stage(sync);p,t=j.data['project'],j.data['fence']
    with pytest.raises(ProtocolError):s.approve(p,t,Digest.of(b'wrong').value,human)
    changed=args.copy();changed[-1]=replace(args[-1],cgroup=Path('/sys/fs/cgroup/other'))
    with pytest.raises(ProtocolError):s.stage_physical(*changed)
    assert s.review(p,t,human)['proposal']==digest


def test_no_staging_without_ack(sync):
    s,args,_=sync
    with pytest.raises(ProtocolError):s.stage_physical(*args)


def test_stage_identity(sync):
    s,args,_=sync;s.synchronize(req(args[0]));changed=args.copy()
    changed[-1]=replace(args[-1],worker_uid=s.ledger.worker_uid+10)
    with pytest.raises(ProtocolError):s.stage_physical(*changed)


def test_revocation_and_history(sync):
    s,_,human=sync;j,r,_,digest,_=stage(sync);p,t=j.data['project'],j.data['fence']
    s.approve(p,t,digest,human); old=s.admit(j)
    rev=req(j,t+1);ack=s.synchronize(rev);assert reopen(s).synchronize(rev)==ack
    for f in (lambda:s.review(p,t,human),lambda:s.approve(p,t,digest,human),lambda:s.admit(j),lambda:s.synchronize(r)):
        with pytest.raises(ProtocolError):f()
    assert s.inspect(j)==old
    with s.ledger._transaction() as c: assert s.ledger._current(c,p)==(t+1,None)


def test_revocation_before_approval(sync):
    s,args,human=sync;j,_,_,digest,_=stage(sync);p,t=j.data['project'],j.data['fence']
    s.synchronize(req(j,t+1))
    with pytest.raises(ProtocolError):s.approve(p,t,digest,human)
    with pytest.raises(ProtocolError):s.stage_physical(*args)


def test_legacy_cannot_bypass(sync):
    s,args,human=sync;j,_,_,digest,_=stage(sync);p,t=j.data['project'],j.data['fence'];l=s.ledger
    review=prepare_review(*args)
    for f in (lambda:l.provision(j,j.digest,args[1],args[5],args[6]),lambda:l.provision_physical(j.digest,review.digest,*args),
              lambda:l.invalidate(p,t+1),lambda:l.admit(j)):
        with pytest.raises(ProtocolError):f()
    s.approve(p,t,digest,human)
    with pytest.raises(ProtocolError):l.admit(j)
    assert s.admit(j)['execution_enabled'] is False


def test_register_disables_legacy_grant(physical_ledger):
    l,args=physical_ledger;j=args[0];s=WorkerFenceService(l)
    l.provision(j,j.digest,args[1],args[5],args[6]); p=j.data['project']
    s.register_project(p,1001 if l.worker_uid!=1001 else 1002)
    with pytest.raises(ProtocolError):l.admit(j)
    with pytest.raises(ProtocolError):s.synchronize(req(j))
    assert s.synchronize(req(j,2))['fence']==2


def test_registration_cannot_change_identity(sync):
    s,args,human=sync;p=args[0].data['project'];l=s.ledger
    for uid in (0,l.worker_uid,l.agent_uid,True):
        with pytest.raises(ProtocolError):s.register_project(str(UUID(int=555)),uid)
    with pytest.raises(sqlite3.IntegrityError):s.register_project(p,human+1)
    assert s.human_uid(p)==human


def test_expiry(sync,monkeypatch):
    s,args,human=sync;j,_,_,digest,_=stage(sync);p,t=j.data['project'],j.data['fence']
    monkeypatch.setattr('sofia.integration.job_ledger.time.time',lambda:j.data['expires'])
    for f in (lambda:s.review(p,t,human),lambda:s.approve(p,t,digest,human),lambda:s.stage_physical(*args)):
        with pytest.raises(ProtocolError):f()


@pytest.mark.parametrize('table',['sync_proposals','sync_approvals','physical_reviews','sync_acks'])
def test_tamper_after_approval(sync,table):
    s,_,human=sync;j,_,_,digest,_=stage(sync);p,t=j.data['project'],j.data['fence'];s.approve(p,t,digest,human)
    field='review' if table=='sync_proposals' else 'record'
    with s.ledger._transaction() as c:c.execute(f'UPDATE {table} SET {field}=?',(b'{}',))
    with pytest.raises(ERR):s.admit(j)


def test_atomic_ack_and_approval_rollback(sync):
    s,args,human=sync;j=args[0];r=req(j);p,t=j.data['project'],j.data['fence']
    with s.ledger._transaction() as c:c.execute("CREATE TRIGGER reject_ack BEFORE INSERT ON sync_acks BEGIN SELECT RAISE(ABORT,'test'); END")
    with pytest.raises(sqlite3.IntegrityError):s.synchronize(r)
    with s.ledger._transaction() as c:
        assert s.ledger._current(c,p) is None
        c.execute('DROP TRIGGER reject_ack')
    s.synchronize(r);d=s.stage_physical(*args)
    with s.ledger._transaction() as c:c.execute("CREATE TRIGGER reject_approval BEFORE INSERT ON sync_approvals BEGIN SELECT RAISE(ABORT,'test'); END")
    with pytest.raises(sqlite3.IntegrityError):s.approve(p,t,d,human)
    with s.ledger._transaction() as c:
        assert s.ledger._current(c,p)==(t,None)
        assert c.execute('SELECT count(*) FROM grants').fetchone()==(0,)
        assert c.execute('SELECT count(*) FROM physical_reviews').fetchone()==(0,)
        c.execute('DROP TRIGGER reject_approval')
    assert s.approve(p,t,d,human)['status']=='APPROVED_OFFLINE'


def test_worker_v2_migration(physical_ledger):
    l,args=physical_ledger;j=args[0];review=prepare_review(*args)
    l.provision_physical(j.digest,review.digest,*args); old=l.admit(j)
    with l._transaction() as c:
        for table in ('image_projects','sync_receipts','sync_approvals','sync_proposals','sync_acks','sync_projects'):c.execute('DROP TABLE '+table)
        c.execute('PRAGMA user_version=2')
    s=reopen(WorkerFenceService(l))
    with s.ledger._transaction() as c:
        assert c.execute('PRAGMA user_version').fetchone()==(4,)
        assert c.execute('SELECT count(*) FROM sync_projects').fetchone()==(0,)
    assert s.ledger.inspect(j)==old
    with pytest.raises(ProtocolError):s.admit(j)


def test_protocol_roles_and_fields(sync,monkeypatch):
    s,args,human=sync;j=args[0];p,t=j.data['project'],j.data['fence'];agent=s.ledger.agent_uid
    def rpc(uid,op,body):
        monkeypatch.setattr(fence_ipc,'peer_credentials',lambda c:PeerCredentials(10,uid,1))
        a,b=socket.socketpair()
        with a,b:
            thread=threading.Thread(target=fence_ipc.handle_fence,args=(b,s));thread.start()
            send(a,{'version':1,'nonce':uuid4().hex,'operation':op,'args':body})
            result=receive(a);thread.join(5);assert not thread.is_alive();return result
    r=req(j)
    assert rpc(human,'sync_fence_offline',r)['error']=='OPERATION_DISABLED'
    assert rpc(agent,'sync_fence_offline',r)['data']==expected_ack(r)
    d=s.stage_physical(*args)
    q={'project':p,'fence':t};a={**q,'proposal':d}
    assert rpc(agent,'review_proposal_offline',q)['error']=='OPERATION_DISABLED'
    assert rpc(agent,'approve_proposal_offline',a)['error']=='OPERATION_DISABLED'
    assert rpc(human,'approve_proposal_offline',{**a,'uid':human})['error']=='FENCE_REQUEST_REJECTED'
    assert rpc(human,'review_proposal_offline',q)['data']['proposal']==d
    assert rpc(human,'approve_proposal_offline',a)['data']['human_uid']==human
    assert rpc(human,'admit_synced_offline',{'job':j.data})['error']=='OPERATION_DISABLED'
    assert rpc(agent,'admit_synced_offline',{'job':j.data})['data']['status']=='ADMITTED_SYNCED_OFFLINE'
    assert rpc(agent,'inspect_synced_offline',{'job':j.data})['data']['status']=='ADMITTED_SYNCED_OFFLINE'
    for who in (agent,human):
        for op in ('execute','provision','mount','stage_physical'):
            assert rpc(who,op,{})['error']=='OPERATION_DISABLED'


def test_unknown_peer_not_read(sync,monkeypatch):
    s,_,human=sync
    monkeypatch.setattr(fence_ipc,'peer_credentials',lambda c:PeerCredentials(10,human+10,1))
    monkeypatch.setattr(fence_ipc,'receive',lambda c:pytest.fail('Untrusted peer read'))
    fence_ipc.handle_fence(None,s);fence_ipc.handle_fence(None,None)


def test_archive_bytes_and_seals(tmp_path):
    with seal_snapshot_files({'src/main.asm':b'code','src/empty':b''}) as tree:
        with archive_tree(tree) as a, archive_tree(tree) as b:
            assert a.descriptor()==b.descriptor();d=a.descriptor()
            assert d['mountable'] is False and d['tree_manifest']==tree.digest
            fd=a.duplicate()
            try:
                assert fcntl.fcntl(fd,fcntl.F_GET_SEALS)&_SEALS==_SEALS
                assert Digest.of(os.pread(fd,d['bytes'],0)).value==d['sha256']
                with pytest.raises(OSError):os.write(fd,b'!')
                with os.fdopen(os.dup(fd),'rb') as f,tarfile.open(fileobj=f,mode='r:') as tar:
                    assert tar.getnames()==['.','src','src/empty','src/main.asm']
                    for entry in tar.getmembers():assert entry.uid==entry.gid==entry.mtime==0
                    assert tar.extractfile('src/main.asm').read()==b'code'
            finally:os.close(fd)
        with pytest.raises(IsolationError):a.descriptor()


def test_archive_empty_dir_and_executable(tmp_path):
    root=tmp_path/'root';root.mkdir();(root/'empty').mkdir();write(root/'bin',b'inert',0o755)
    with capture(root) as tree, archive_tree(tree) as a:
        with os.fdopen(a.duplicate(),'rb') as f,tarfile.open(fileobj=f,mode='r:') as tar:
            assert tar.getmember('empty').isdir() and tar.getmember('bin').mode==0o555
    with pytest.raises(IsolationError):archive_tree(tree)


def test_archive_invalid_handles(monkeypatch):
    with pytest.raises(IsolationError):archive_tree(None)
    with pytest.raises(IsolationError):SealedArchive(1,1,'bad','bad')
    with seal_snapshot_files({'src/a':b'abc'}) as tree:
        monkeypatch.setattr('sofia.infrastructure.linux.mount_sources.MAX_ARCHIVE',1)
        with pytest.raises(IsolationError):archive_tree(tree)


def test_mount_preparation_review(bundle):
    args,_,_=bundle;review=prepare_review(*args)
    prepared,raw=prepare_mount_sources(review.digest,*args)
    with prepared:
        data=json.loads(raw);assert data['physical_review']==review.digest.value
        assert data['mountable'] is data['execution_enabled'] is data['live_image_attested'] is False
        assert raw==mount_preparation_record(review,prepared)
        assert data['snapshot_archive']['tree_manifest']==args[2].digest
        assert data['rootfs_archive']['tree_manifest']==args[3].digest
        with pytest.raises(ProtocolError):mount_preparation_record(prepare_review(*args),None)
    with pytest.raises(ProtocolError):prepare_mount_sources(Digest.of(b'wrong'),*args)


def test_archive_review_mismatch(bundle):
    args,_,_=bundle;review=prepare_review(*args)
    with seal_snapshot_files({'different':b'bytes'}) as other, prepare_archives(other,args[3]) as candidate:
        with pytest.raises(ProtocolError):mount_preparation_record(review,candidate)


@pytest.mark.parametrize('field,value',[('status','PASS'),('execution_enabled',True),('physical_review','a'*64),('receipt','a'*64),('fence',7),('epoch',str(UUID(int=9999)))])
def test_combined_receipt_tampering(sync,field,value):
    from sofia.integration.fence_sync import check_synced_receipt
    s,_,human=sync;j,_,ack,digest,_=stage(sync);p,t=j.data['project'],j.data['fence']
    s.approve(p,t,digest,human);r=s.admit(j)
    assert check_synced_receipt(r,j,ack)==r
    with pytest.raises(ERR):check_synced_receipt({**r,field:value},j,ack)


def test_receipt_atomic_and_historical_tamper(sync):
    s,_,human=sync;j,_,ack,digest,_=stage(sync);p,t=j.data['project'],j.data['fence'];s.approve(p,t,digest,human)
    with s.ledger._transaction() as c:c.execute("CREATE TRIGGER reject_receipt BEFORE INSERT ON sync_receipts BEGIN SELECT RAISE(ABORT,'test'); END")
    with pytest.raises(sqlite3.IntegrityError):s.admit(j)
    with s.ledger._transaction() as c:
        assert c.execute('SELECT count(*) FROM claims').fetchone()==(0,)
        c.execute('DROP TRIGGER reject_receipt')
    receipt=s.admit(j); assert s.inspect(j)==receipt
    with s.ledger._transaction() as c:c.execute('UPDATE sync_receipts SET record=?',(b'{}',))
    with pytest.raises(ProtocolError):s.inspect(j)


def test_wrong_project_approver(sync):
    s,args,human=sync;j,_,ack,digest,_=stage(sync)
    other=str(UUID(int=9998));s.register_project(other,human+1)
    with pytest.raises(ProtocolError):s.review(j.data['project'],j.data['fence'],human+1)
    with pytest.raises(ProtocolError):s.approve(j.data['project'],j.data['fence'],digest,human+1)


def test_sync_ack_quota_and_nonce_reuse(sync,monkeypatch):
    s,args,_=sync;j=args[0];r=req(j);s.synchronize(r)
    with pytest.raises(sqlite3.IntegrityError):s.synchronize(req(j,2,r['request_id']))
    monkeypatch.setattr('sofia.integration.fence_sync.MAX_CLAIMS',1)
    with pytest.raises(ProtocolError):s.synchronize(req(j,2))
    assert s.synchronize(r)==expected_ack(r)


def test_operator_client_contract(sync,monkeypatch):
    s,args,human=sync;j,r,ack,digest,_=stage(sync);p,t=j.data['project'],j.data['fence']
    # Local UID is worker in this fixture; simulate operator client identity only.
    monkeypatch.setattr(fence_ipc,'_operator_identity',lambda uid:None)
    review=s.review(p,t,human);approval=s.approve(p,t,digest,human)
    monkeypatch.setattr(fence_ipc,'_rpc',lambda *args:review)
    assert fence_ipc.operator_review('/tmp/example.sock',s.ledger.worker_uid,p,t)==review
    for data in ({**review,'execution_enabled':True},{**review,'proposal':'a'*64},{**review,'job':{}}):
        monkeypatch.setattr(fence_ipc,'_rpc',lambda *args,d=data:d)
        with pytest.raises(ERR):fence_ipc.operator_review('/tmp/example.sock',s.ledger.worker_uid,p,t)
    # Test response bound to actual local client UID, with stub receipt.
    from sofia.integration.fence_sync import _approved_record
    mine=_approved_record(p,t,os.geteuid(),digest,approval['approved'])
    monkeypatch.setattr(fence_ipc,'_rpc',lambda *args:mine)
    assert fence_ipc.operator_approve('/tmp/example.sock',s.ledger.worker_uid,p,t,digest)==mine
    monkeypatch.setattr(fence_ipc,'_rpc',lambda *args:approval)
    with pytest.raises(ProtocolError):fence_ipc.operator_approve('/tmp/example.sock',s.ledger.worker_uid,p,t,digest)


def test_operator_cli_interactive_contract(monkeypatch,capsys):
    from sofia.integration import fence_operator as cli
    digest='a'*64; argv=['/tmp/example.sock','2',str(UUID(int=3)),'1']
    seen=[]
    monkeypatch.setattr(cli,'operator_review',lambda *a:{'proposal':digest,'execution_enabled':False})
    monkeypatch.setattr(cli,'operator_approve',lambda *a:seen.append(a) or {'execution_enabled':False})
    assert cli.main(argv)==0 and seen==[]
    monkeypatch.setattr(cli.sys.stdin,'isatty',lambda:False)
    assert cli.main(argv+['--approve'])==1 and seen==[]
    monkeypatch.setattr(cli.sys.stdin,'isatty',lambda:True)
    monkeypatch.setattr(cli.sys.stdout,'isatty',lambda:True)
    monkeypatch.setattr('builtins.input',lambda s:'wrong')
    assert cli.main(argv+['--approve'])==1 and seen==[]
    monkeypatch.setattr('builtins.input',lambda s:digest)
    assert cli.main(argv+['--approve'])==0 and seen[-1][-1]==digest
    assert 'OFFLINE_APPROVAL_REJECTED' in capsys.readouterr().err
