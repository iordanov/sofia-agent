"""Admission-only worker protocol; no process execution by the worker."""
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import replace
from pathlib import Path
from uuid import UUID
import pytest
from sofia.domain import (Action, ActionId, ActionKind, ActorId, ApprovalId, Digest, ExecutionResult,
    Outcome, ProfilePayload, ProjectId, ResourceLimits, TaskId)
from sofia.domain.errors import SofiaError
from sofia.application.security import ProfileRule
from sofia.adapters.outbound.development.manifest import canonical, encode_snapshot
from sofia.integration.job_contract import JobBinding, toolchain_manifest, sandbox_manifest, verify_inputs, bind_pending_job, LIMIT_NAMES
from sofia.integration.job_ledger import AdmissionLedger
from sofia.integration.job_ipc import check_receipt, handle_job, submit_offline, inspect_offline
from sofia.integration.protocol import ProtocolError, receive, send

ROOT=Path(__file__).resolve().parents[2]
EPOCH=str(UUID(int=999))
ERR=(ProtocolError,SofiaError,ValueError,TypeError,sqlite3.Error)


def example(n=1,fence=1,project=2,expires=None,epoch=EPOCH,kind=ActionKind.BUILD):
    def uid(cls,i): return cls(UUID(int=i))
    argv=('/usr/bin/make',) if kind is ActionKind.BUILD else ('/usr/bin/python','-m','pytest')
    profile=ProfileRule.command(kind,'reference',argv)
    action=Action(uid(ActionId,100+n),uid(TaskId,50+n),uid(ProjectId,project),kind,ProfilePayload(profile.profile,profile.digest))
    actor=uid(ActorId,3); approval=uid(ApprovalId,200+n)
    limits=ResourceLimits(30,128,100)
    limit_list=[getattr(limits,k) for k in LIMIT_NAMES]
    proof=Digest.canonical({'actor':str(actor),'project':str(action.project_id),'action':action.digest.value,
                           'policy':1,'approval':str(approval),'limits':limit_list})
    snapshot=encode_snapshot({'src/main.asm':b'ld a,1\n'})
    toolchain=toolchain_manifest(argv,Digest.of(b'synthetic rootfs descriptor'),Digest.of(b'synthetic tool'))
    sandbox=sandbox_manifest(limits)
    obj={'version':1,'epoch':epoch,'fence':fence,'actor':str(actor),'project':str(action.project_id),
         'task':str(action.task_id),'action':str(action.id),'kind':kind.value,'profile':profile.profile,
         'profile_digest':profile.digest.value,'dependencies':[],'action_digest':action.digest.value,'policy':1,
         'approval':str(approval),'approval_record':Digest.of(b'synthetic approval').value,
         'expires':int(time.time())+120 if expires is None else expires,'authorization':proof.value,
         'snapshot':Digest.of(snapshot).value,'revision':0,'toolchain':Digest.of(toolchain).value,
         'sandbox':Digest.of(sandbox).value,'argv':list(argv),'limits':limit_list}
    return JobBinding.from_wire(obj),snapshot,toolchain,sandbox


def changed(job,**kw): return JobBinding.from_wire({**job.data,**kw})


@pytest.mark.parametrize('kind',[ActionKind.BUILD,ActionKind.TEST])
def test_exact_binding(kind):
    j,*inputs=example(kind=kind)
    verify_inputs(j,*inputs)
    assert JobBinding(j.raw)==j and j.digest==Digest.of(j.raw)
    d=j.data; d['argv'].append('other'); assert j.data!=d


@pytest.mark.parametrize('field,value',[
    ('version',True),('version',2),('epoch','invalid'),('fence',0),('fence',True),('revision',-1),('project',str(UUID(int=99))),
    ('actor',str(UUID(int=98))),('task',str(UUID(int=97))),('action',str(UUID(int=96))),('kind','git_push'),
    ('profile','different'),('profile_digest','a'*64),('action_digest','a'*64),('policy',2),('approval',str(UUID(int=95))),
    ('approval_record','bad'),('authorization','a'*64),('snapshot','bad'),('toolchain','bad'),('sandbox','a'*64),
    ('argv',['/bin/sh']),('argv',['/usr/bin/make','evil']),('argv','make'),('limits',[30,128,100,1,64,1]),
    ('limits',[30,128,100,1048576,65,1073741824]),('limits',[True,128,100,1048576,64,1073741824]),
    ('dependencies',[str(UUID(int=101))]),('dependencies',[str(UUID(int=4)),str(UUID(int=3))]),('extra','not allowed')])
def test_mutated_binding_rejected(field,value):
    j,*_=example()
    with pytest.raises(ERR): changed(j,**{field:value})


@pytest.mark.parametrize('index',[0,1,2])
def test_staged_bytes_mismatch(index):
    j,*inputs=example(); inputs[index]+=b'!'
    with pytest.raises(ERR): verify_inputs(j,*inputs)


def test_noncanonical_rejected():
    j,*_=example()
    with pytest.raises(ERR): JobBinding(j.raw+b' ')


def test_matching_digest_invalid_manifest():
    j,src,tc,sb=example(); src=b'{"files":{},"version":2}'
    with pytest.raises(ERR): verify_inputs(changed(j,snapshot=Digest.of(src).value),src,tc,sb)
    tc=canonical({'version':1,'argv':['/usr/bin/ninja'],'rootfs':Digest.of(b'a').value,'executable':Digest.of(b'b').value})
    with pytest.raises(ERR): verify_inputs(changed(j,toolchain=Digest.of(tc).value),example()[1],tc,sb)


@pytest.fixture
def ledger(tmp_path):
    if os.geteuid()==0: pytest.skip('worker ledger requires nonroot')
    d=tmp_path/'worker-state'; d.mkdir(mode=0o700)
    return AdmissionLedger(d,1 if os.getuid()!=1 else 2,EPOCH,initialize=True)


def provision(l,bundle):
    j,*inputs=bundle;l.provision(j,j.digest,*inputs);return j


def test_durable_admission_and_inspection(ledger):
    l=ledger;j=provision(l,example()); r=l.admit(j)
    assert check_receipt(r,j)==r and r['execution_enabled'] is False
    l=AdmissionLedger(l.directory,l.agent_uid,EPOCH)
    assert l.inspect(j)==r
    with pytest.raises(ERR):l.admit(j)
    l.invalidate(j.data['project'],2)
    assert l.inspect(j)==r
    with pytest.raises(ERR):l.admit(j)


def test_no_unapproved_or_reprovision(ledger):
    j,*inputs=example()
    with pytest.raises(ERR):ledger.admit(j)
    with pytest.raises(ERR):ledger.inspect(j)
    with pytest.raises(ERR):ledger.provision(j,Digest.of(b'wrong'),*inputs)
    provision(ledger,(j,*inputs));ledger.invalidate(j.data['project'],2)
    with pytest.raises(ERR):ledger.admit(j)
    with pytest.raises(ERR):ledger.provision(changed(j,fence=3),changed(j,fence=3).digest,*inputs)


def test_stale_and_future_unregistered_fences(ledger):
    j=provision(ledger,example()); k=provision(ledger,example(n=2,fence=3))
    with pytest.raises(ERR):ledger.admit(j)
    with pytest.raises(ERR):ledger.admit(changed(k,fence=4))
    with pytest.raises(ERR):ledger.invalidate(k.data['project'],2)
    assert ledger.admit(k)['fence']==3


def test_independent_project_fences(ledger):
    a=provision(ledger,example(n=1,project=2,fence=9)); b=provision(ledger,example(n=2,project=7,fence=1))
    assert ledger.admit(a)['fence']==9 and ledger.admit(b)['fence']==1


@pytest.mark.parametrize('field,value',[('revision',9),('snapshot','a'*64),('toolchain','b'*64),('approval_record','c'*64),('expires',None)])
def test_structurally_valid_mutation_requires_whole_job_grant(ledger,field,value):
    j=provision(ledger,example()); value=j.data['expires']+1 if value is None else value
    k=changed(j,**{field:value})
    with pytest.raises(ERR):ledger.admit(k)
    assert ledger.admit(j)['job']==j.digest.value


def test_epoch_and_expiry(ledger,monkeypatch):
    j,*inputs=example(epoch=str(UUID(int=123)))
    with pytest.raises(ERR):ledger.provision(j,j.digest,*inputs)
    for seconds in (-1,901):
        j,*inputs=example(expires=int(time.time())+seconds)
        with pytest.raises(ERR):ledger.provision(j,j.digest,*inputs)
    j=provision(ledger,example());monkeypatch.setattr('sofia.integration.job_ledger.time.time',lambda:j.data['expires'])
    with pytest.raises(ERR):ledger.admit(j)


def test_duplicate_concurrent_claim(ledger):
    j=provision(ledger,example()); results=[]; barrier=threading.Barrier(2)
    def work():
        barrier.wait(3)
        try: results.append(ledger.admit(j))
        except ERR: results.append(None)
    ts=[threading.Thread(target=work) for _ in range(2)]
    for t in ts:t.start()
    for t in ts:t.join(5);assert not t.is_alive()
    assert len(results)==2 and sum(x is not None for x in results)==1


def test_ledger_no_auto_create_or_config_change(ledger):
    l=ledger
    with pytest.raises(ERR):AdmissionLedger(l.directory,l.agent_uid,EPOCH,initialize=True)
    with pytest.raises(ERR):AdmissionLedger(l.directory,l.agent_uid,str(UUID(int=987)))
    with pytest.raises(ERR):AdmissionLedger(l.directory,3 if l.worker_uid!=3 else 4,EPOCH)
    l.path.unlink()
    with pytest.raises(ERR):AdmissionLedger(l.directory,l.agent_uid,EPOCH)
    assert not l.path.exists()


def test_ledger_permissions(ledger):
    ledger.path.chmod(0o644)
    with pytest.raises(ERR):ledger.invalidate(str(UUID(int=2)),1)


def test_reject_unsafe_root(tmp_path):
    if os.geteuid()!=0:pytest.skip('root rejection harness')
    with pytest.raises(ERR):AdmissionLedger(tmp_path,1,EPOCH,initialize=True)


@pytest.mark.parametrize('field,value',[('protocol',True),('status','PASS'),('job','a'*64),('fence',2),('admitted',0),('receipt','a'*64),('execution_enabled',True),('extra',0)])
def test_receipt_rejects_tampering(field,value):
    j,*_=example();o=j.data;now=o['expires']-1
    r={'protocol':1,'status':'ADMITTED_OFFLINE','job':j.digest.value,'fence':o['fence'],'admitted':now,
       'receipt':Digest.canonical({'version':1,'epoch':o['epoch'],'job':j.digest.value,'fence':o['fence'],'admitted':now,'execution_enabled':False}).value,'execution_enabled':False}
    assert check_receipt(r,j)==r
    with pytest.raises(ERR):check_receipt({**r,field:value},j)


def test_real_uid_job_protocol():
    """Root only drops child privileges. No worker command/sandbox/API executed."""
    if os.geteuid()!=0:pytest.skip('distinct UID harness needs privilege drop')
    with tempfile.TemporaryDirectory(prefix='sofia-job-e2e-') as name:
        d=Path(name);d.chmod(0o755);agent,worker,gid=65534,2,65534
        for folder,mode in [('state',0o700),('run',0o750)]:
            p=d/folder;p.mkdir();os.chown(p,worker,gid);p.chmod(mode)
        j,src,tc,sb=example(); data=d/'job.json';data.write_bytes(j.raw);data.chmod(0o644)
        for n,b in [('snapshot',src),('toolchain',tc),('sandbox',sb)]:
            p=d/n;p.write_bytes(b);p.chmod(0o644)
        env=dict(os.environ,PYTHONPATH=str(ROOT/'src'),PYTHONDONTWRITEBYTECODE='1')
        server='''from pathlib import Path
import sys
from sofia.integration.job_contract import JobBinding
from sofia.integration.job_ledger import AdmissionLedger
from sofia.integration.job_ipc import serve_jobs
p=Path(sys.argv[1]); j=JobBinding((p/'job.json').read_bytes()); new=sys.argv[2]=='yes'
l=AdmissionLedger(p/'state',65534,j.data['epoch'],initialize=new)
if new: l.provision(j,j.digest,*[(p/n).read_bytes() for n in ('snapshot','toolchain','sandbox')])
serve_jobs(p/'run/job.sock',65534,l)
'''
        client='''from pathlib import Path
import sys,json
from sofia.integration.job_contract import JobBinding
from sofia.integration.job_ipc import submit_offline,inspect_offline,revoke_fence_offline
from sofia.integration.rpc import call
p=Path(sys.argv[1]);j=JobBinding((p/'job.json').read_bytes())
try:
 if sys.argv[2]=='execute': r=call(p/'run/job.sock',2,{'version':1,'nonce':'a'*32,'operation':'execute','args':{}})
 elif sys.argv[2]=='revoke': r=revoke_fence_offline(p/'run/job.sock',2,j.data['epoch'],j.data['project'],j.data['fence']+1)
 else: r=(inspect_offline if sys.argv[2]=='inspect' else submit_offline)(p/'run/job.sock',int(sys.argv[3]),j)
 print(json.dumps(r))
except Exception: sys.exit(2)
'''
        def start(new):
            proc=subprocess.Popen([sys.executable,'-c',server,str(d),'yes' if new else 'no'],user=worker,group=gid,extra_groups=[],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
            deadline=time.monotonic()+8
            while not (d/'run/job.sock').exists():
                assert proc.poll() is None,proc.stderr.read().decode() if proc.poll() is not None else ''
                assert time.monotonic()<deadline;time.sleep(.02)
            return proc
        def run(mode,uid=agent,expected=worker):
            return subprocess.run([sys.executable,'-c',client,str(d),mode,str(expected)],user=uid,group=gid,extra_groups=[],env=env,capture_output=True,text=True,timeout=8)
        def stop(proc):
            proc.terminate();proc.communicate(timeout=5)
            # Controlled fixture cleanup only after confirmed worker exit.
            (d/'run/job.sock').unlink(missing_ok=True)
        proc=start(True)
        try:
            assert run('admit',uid=1).returncode==2
            assert run('admit',expected=1).returncode==2
            denied=run('execute');assert json.loads(denied.stdout)['error']=='EXECUTION_DISABLED'
            r=run('admit');assert r.returncode==0,r.stderr
            receipt=json.loads(r.stdout);assert receipt['execution_enabled'] is False
            assert run('admit').returncode==2
            assert run('revoke',uid=1).returncode==2
            rev=run('revoke');assert rev.returncode==0 and json.loads(rev.stdout)['status']=='FENCE_REVOKED'
            assert run('revoke').returncode==2
        finally:stop(proc)
        proc=start(False)
        try:
            assert run('admit').returncode==2
            r=run('inspect');assert r.returncode==0 and json.loads(r.stdout)==receipt
        finally:stop(proc)


def test_revocation_of_existing_only(ledger):
    p=str(UUID(int=8))
    with pytest.raises(ERR):ledger.invalidate(p,3,existing_only=True)
    j=provision(ledger,example(project=8))
    ack=ledger.invalidate(p,2,existing_only=True)
    assert ack['execution_enabled'] is False and ack['fence']==2
    with pytest.raises(ERR):ledger.admit(j)
    with pytest.raises(ERR):ledger.invalidate(p,2,existing_only=True)
    k=provision(ledger,example(n=2,project=8,fence=3));assert ledger.admit(k)['fence']==3


def test_quotas(ledger,monkeypatch):
    monkeypatch.setattr('sofia.integration.job_ledger.MAX_PROJECTS',1)
    monkeypatch.setattr('sofia.integration.job_ledger.MAX_CLAIMS',1)
    j=provision(ledger,example())
    with pytest.raises(ERR):ledger.invalidate(str(UUID(int=8)),1)
    with pytest.raises(ERR):provision(ledger,example(n=2,fence=2))
    assert ledger.admit(j)['status']=='ADMITTED_OFFLINE'


def test_failed_claim_rolls_back(ledger):
    j=provision(ledger,example())
    with sqlite3.connect(ledger.path) as c:
        c.execute("CREATE TRIGGER reject_claim BEFORE INSERT ON claims BEGIN SELECT RAISE(ABORT,'test failure'); END")
    with pytest.raises(ERR):ledger.admit(j)
    with pytest.raises(ERR):ledger.inspect(j)
    with sqlite3.connect(ledger.path) as c:c.execute('DROP TRIGGER reject_claim')
    assert ledger.admit(j)['status']=='ADMITTED_OFFLINE'


def test_abrupt_process_exit_rolls_back(ledger):
    j=provision(ledger,example())
    program="""import sqlite3,os,sys
c=sqlite3.connect(sys.argv[1]);c.execute('BEGIN IMMEDIATE');c.execute('UPDATE fences SET token=999,job=NULL');os._exit(7)
"""
    r=subprocess.run([sys.executable,'-c',program,str(ledger.path)],timeout=5)
    assert r.returncode==7
    l=AdmissionLedger(ledger.directory,ledger.agent_uid,EPOCH)
    assert l.admit(j)['fence']==1


def test_protocol_in_process_contract(ledger,monkeypatch):
    """Instrumented handler with mock credentials; real distinct-UID test is separate."""
    from sofia.integration import job_ipc
    from sofia.infrastructure.linux.peer import PeerCredentials
    monkeypatch.setattr(job_ipc,'peer_credentials',lambda c:PeerCredentials(10,ledger.agent_uid,1))
    j=provision(ledger,example())
    def rpc(operation,args):
        a,b=socket.socketpair()
        with a,b:
            t=threading.Thread(target=job_ipc.handle_job,args=(b,ledger));t.start()
            send(a,{'version':1,'nonce':'a'*32,'operation':operation,'args':args})
            out=receive(a);t.join(4);assert not t.is_alive();return out
    assert rpc('provision',{})['error']=='EXECUTION_DISABLED'
    assert rpc('execute',{})['error']=='EXECUTION_DISABLED'
    assert rpc('admit_offline',{'job':j.data,'command':'make'})['error']=='JOB_REJECTED'
    assert rpc('admit_offline',{'job':changed(j,revision=2).data})['error']=='JOB_REJECTED'
    r=rpc('admit_offline',{'job':j.data});assert r['ok'] and check_receipt(r['data'],j)
    assert rpc('admit_offline',{'job':j.data})['error']=='JOB_REJECTED'
    assert rpc('inspect_offline',{'job':j.data})['data']==r['data']
    args={'epoch':EPOCH,'project':j.data['project'],'fence':2}
    assert rpc('revoke_fence_offline',{**args,'epoch':str(UUID(int=50))})['error']=='JOB_REJECTED'
    assert rpc('revoke_fence_offline',{**args,'project':str(UUID(int=999))})['error']=='JOB_REJECTED'
    assert rpc('revoke_fence_offline',args)['data']['status']=='FENCE_REVOKED'
    assert rpc('revoke_fence_offline',args)['error']=='JOB_REJECTED'
    assert rpc('inspect_offline',{'job':j.data})['data']==r['data']


def test_handler_no_read_without_peer(ledger,monkeypatch):
    from sofia.integration import job_ipc
    from sofia.infrastructure.linux.peer import PeerCredentials
    monkeypatch.setattr(job_ipc,'peer_credentials',lambda c:PeerCredentials(10,ledger.worker_uid,1))
    monkeypatch.setattr(job_ipc,'receive',lambda c:pytest.fail('Must not read unauthenticated peer'))
    job_ipc.handle_job(None,ledger)
    job_ipc.handle_job(None,None)


def test_client_contract(ledger,monkeypatch):
    from sofia.integration import job_ipc
    j=provision(ledger,example());r=ledger.admit(j)
    def fake_call(path,uid,req):
        assert uid==ledger.agent_uid and path=='/tmp/test.sock'
        if req['operation']=='revoke_fence_offline':
            return {'ok':True,'data':{'protocol':1,'status':'FENCE_REVOKED','execution_enabled':False,**req['args']}}
        assert req['args']=={'job':j.data}
        return {'ok':True,'data':r}
    monkeypatch.setattr(job_ipc,'call',fake_call)
    assert submit_offline('/tmp/test.sock',ledger.agent_uid,j)==r
    assert inspect_offline('/tmp/test.sock',ledger.agent_uid,j)==r
    assert job_ipc.revoke_fence_offline('/tmp/test.sock',ledger.agent_uid,EPOCH,j.data['project'],2)['fence']==2
    for f in (submit_offline,inspect_offline):
        with pytest.raises(ERR):f('/tmp/test.sock',ledger.worker_uid,j)
    monkeypatch.setattr(job_ipc,'call',lambda *args:{'ok':False})
    with pytest.raises(ERR):submit_offline('/tmp/test.sock',ledger.agent_uid,j)
    with pytest.raises(ERR):job_ipc.revoke_fence_offline('/tmp/test.sock',ledger.agent_uid,EPOCH,j.data['project'],2)
    monkeypatch.setattr(job_ipc,'call',lambda *args:{'ok':True,'data':{'protocol':1,'status':'FENCE_REVOKED','execution_enabled':True,'epoch':EPOCH,'project':j.data['project'],'fence':2}})
    with pytest.raises(ERR):job_ipc.revoke_fence_offline('/tmp/test.sock',ledger.agent_uid,EPOCH,j.data['project'],2)


def test_job_admission_not_wired_to_offline_service():
    import ast
    from sofia.integration import composition, job_ipc, job_ledger, job_contract
    for mod in (job_ipc,job_ledger,job_contract):
        tree=ast.parse(Path(mod.__file__).read_text())
        for node in ast.walk(tree):
            if isinstance(node,ast.Import):
                assert not any(a.name.split('.')[0] in ('subprocess','requests','openai') for a in node.names)
            elif isinstance(node,ast.ImportFrom):
                assert not any(a.name in ('SandboxWorker','OpenAIBackend','OpenAITransport') for a in node.names)
    assert 'job_ipc' not in Path(composition.__file__).read_text()
