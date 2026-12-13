"""Real SQLite, explicit local routes, separate Linux UIDs in optional root harness.

The root harness only drops privileges into two test accounts; no worker/API
execution, no host modifications beyond a temporary directory.
"""
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from dataclasses import replace
from uuid import UUID,uuid4
import pytest
from sofia.domain import ProjectId, TaskId, Digest
from sofia.domain.errors import AccessDenied, RevisionConflict
from sofia.application.errors import PersistenceError
from sofia.adapters.outbound.development import ABSENT
from sofia.adapters.outbound.storage import SQLiteUnitOfWork
from sofia.integration import config as cfg
from sofia.integration.composition import (initialize, compose_offline, service_lock, DisabledModel)
from sofia.integration.protocol import ProtocolError, receive, send
from sofia.integration.rpc import dispatch, call
from sofia.integration.worker_ipc import handle_health, probe
from sofia.integration.policy_binding import binding

ROOT=Path(__file__).resolve().parents[2]
P=str(UUID(int=2)); A=str(UUID(int=1)); OTHER=str(UUID(int=5))


def configuration(directory, service_uid, client_uid, group):
    obj=json.loads((ROOT/'config/examples/offline.json').read_text())
    obj.update(service_uid=service_uid,socket_group=group,state_dir=str(directory/'state'),socket=str(directory/'run/control.sock'))
    obj['peers']=[{'uid':client_uid,'actor':A}]
    return obj


def request(op,**args): return {'version':1,'nonce':uuid4().hex,'operation':op,'args':args}


@pytest.fixture
def offline(tmp_path):
    if os.geteuid()==0 or os.getegid()==0: pytest.skip('offline composition requires nonroot UID/GID')
    for name in ('state','run'): (tmp_path/name).mkdir(mode=0o700 if name=='state' else 0o750)
    obj=configuration(tmp_path,os.geteuid(),1 if os.geteuid()!=1 else 2,os.getegid())
    path=tmp_path/'config.json';path.write_text(json.dumps(obj));path.chmod(0o600)
    conf=cfg.load_config(path)
    return conf,path,obj


def test_nonroot_composition_persistent_binding(offline):
    conf,path,obj=offline
    assert initialize(conf)['execution_enabled'] is False
    with service_lock(conf):
        gateway=compose_offline(conf)
        assert gateway is not None
        with pytest.raises(PersistenceError):
            with service_lock(conf): pass
    with pytest.raises(PersistenceError): initialize(conf)
    obj['projects'][0]['paths'][0]['prefix']='lib';path.write_text(json.dumps(obj))
    changed=cfg.load_config(path)
    with service_lock(changed),pytest.raises(PersistenceError): compose_offline(changed)


def test_missing_or_unbound_database(offline):
    conf,_,_=offline
    with service_lock(conf),pytest.raises(PersistenceError): compose_offline(conf)
    initialize(conf)
    u=SQLiteUnitOfWork(conf.state_dir)
    with u.transaction(): u._run('DELETE FROM integration_binding',())
    with service_lock(conf),pytest.raises(PersistenceError): compose_offline(conf)


def test_config_file_permissions(offline):
    conf,path,obj=offline
    path.chmod(0o666)
    with pytest.raises(ProtocolError): cfg.load_config(path)
    path.chmod(0o600);link=path.with_name('link');link.symlink_to(path)
    with pytest.raises((OSError,ProtocolError)): cfg.load_config(link)
    os.link(path,path.with_name('hardlink'))
    with pytest.raises(ProtocolError): cfg.load_config(path)


def test_wrong_service_identity(offline):
    conf,path,obj=offline
    obj['service_uid']=10001 if os.geteuid()!=10001 else 10002
    path.write_text(json.dumps(obj))
    with pytest.raises(ProtocolError): cfg.load_config(path)
    with pytest.raises(AccessDenied): initialize(replace(conf,service_uid=obj['service_uid']))


def test_disabled_model():
    from sofia.application.errors import SandboxUnavailable
    with pytest.raises(SandboxUnavailable): DisabledModel().propose(None,None,None)


def test_root_refused(tmp_path):
    if os.geteuid()!=0: pytest.skip('root-specific rejection')
    obj=configuration(tmp_path,65534,1,65534)
    conf=cfg.parse_config(json.dumps(obj).encode())
    with pytest.raises(AccessDenied): initialize(conf)
    with pytest.raises(ProtocolError): probe('/tmp/nonexistent.sock',65534)


def _env():
    return {'PATH':os.defpath,'PYTHONPATH':str(ROOT/'src'),'PYTHONDONTWRITEBYTECODE':'1','LANG':'C.UTF-8'}


def _run(uid,gid,*args,input=None):
    return subprocess.run([sys.executable,'-m','sofia.integration',*map(str,args)],user=uid,group=gid,extra_groups=[],cwd=ROOT,
                          env=_env(),input=input,text=True,capture_output=True,timeout=10)


def _start(uid,gid,*args):
    return subprocess.Popen([sys.executable,'-m','sofia.integration',*map(str,args)],user=uid,group=gid,extra_groups=[],cwd=ROOT,
                            env=_env(),stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)


def _ready(process,path):
    end=time.monotonic()+5
    while time.monotonic()<end:
        if process.poll() is not None:
            raise AssertionError(process.communicate())
        if path.is_socket(): return
        time.sleep(.025)
    raise AssertionError('Socket startup timeout')


def _stop(process):
    if process.poll() is None: process.terminate()
    process.communicate(timeout=5)


@pytest.fixture
def identities():
    if os.geteuid()!=0: pytest.skip('separate UID harness needs root to drop privileges; services never root')
    # Numeric test UIDs only; no account creation. Rootless user namespaces are
    # not assumed. Skip if no accessible checkout or missing setuid capability.
    if not os.access(ROOT/'src/sofia/integration/__init__.py',os.R_OK): pytest.skip('checkout unavailable')
    with tempfile.TemporaryDirectory(prefix='sofia-offline-e2e-') as name:
        d=Path(name);d.chmod(0o755)
        service,client,worker,gid=65534,1,2,65534
        for folder,uid,mode in [('state',service,0o700),('run',service,0o750),('worker',worker,0o750)]:
            p=d/folder;p.mkdir();os.chown(p,uid,gid);p.chmod(mode)
        obj=configuration(d,service,client,gid)
        config=d/'config.json';config.write_text(json.dumps(obj));config.chmod(0o644)
        yield d,config,service,client,worker,gid


@pytest.fixture
def daemon(identities):
    d,config,service,client,worker,gid=identities
    result=_run(service,gid,'initialize','--config',config)
    assert result.returncode==0,result.stderr
    process=_start(service,gid,'serve','--config',config)
    try:
        path=d/'run/control.sock';_ready(process,path)
        def rpc(op,uid=client,expected=service,**args):
            result=_run(uid,gid,'call','--socket',path,'--server-uid',expected,input=json.dumps({'operation':op,'args':args}))
            return result,json.loads(result.stdout) if result.stdout else None
        yield rpc,d,config,service,client,worker,gid
    finally: _stop(process)


def data(rpc,op,**args):
    proc,resp=rpc(op,**args)
    assert proc.returncode==0,(proc.stderr,resp)
    assert resp['ok']; return resp['data']


def error(rpc,op,code,**args):
    proc,resp=rpc(op,**args)
    assert proc.returncode==2 and resp and resp['error']==code,(proc.stderr,resp)


def make_patch(rpc,path='src/main.asm',replacement='ld a, $01\n'):
    staged=data(rpc,'stage_patch',project=P,path=path,replacement=replacement)['digest']
    task=data(rpc,'task_create',project=P,goal='Virtual assembly change')['task']
    data(rpc,'begin_plan',project=P,task=task)
    plan=data(rpc,'accept_plan',project=P,task=task,revision=1,actions=[{'kind':'apply_patch','depends_on':[],
        'payload':{'path':path,'expected':ABSENT.value,'patch':staged}}])
    action=plan['actions'][0]['id'];data(rpc,'start',project=P,task=task)
    return task,action


def test_cli_real_two_uid_end_to_end(daemon):
    rpc,d,config,service,client,worker,gid=daemon
    assert data(rpc,'workspace_head',project=P)['revision']==0
    task,action=make_patch(rpc)
    error(rpc,'grant','ACCESS_DENIED',project=P,task=task,action=action)
    error(rpc,'step','ACCESS_DENIED',project=P,task=task)
    pin=data(rpc,'pin',project=P,task=task,action=action);assert pin['revision']==0
    assert data(rpc,'step',project=P,task=task)['state']=='waiting_approval'
    approval=data(rpc,'grant',project=P,task=task,action=action)
    result=data(rpc,'step',project=P,task=task,approval=approval['approval'])
    assert result['results'][0]['outcome']=='pass'
    assert data(rpc,'workspace_head',project=P)['revision']==1
    assert data(rpc,'report',project=P,action=action)['digest']==result['results'][0]['evidence']
    assert data(rpc,'validate',project=P,task=task)['state']=='validating'
    assert 'goal' not in data(rpc,'task_get',project=P,task=task)
    error(rpc,'step','INVALID_TRANSITION',project=P,task=task,approval=approval['approval'])
    # SQLite read in a separate process as service UID, no raw source over RPC.
    program='from sofia.adapters.outbound.storage import SQLiteUnitOfWork; from sofia.domain import ProjectId; from uuid import UUID; from pathlib import Path; import sys; u=SQLiteUnitOfWork(Path(sys.argv[1]));\nwith u.transaction():\n print(u._run("SELECT revision FROM dev_heads",()).fetchone()[0]); print(len(u.security_audit.all()))'
    result=subprocess.run([sys.executable,'-c',program,str(d/'state')],user=service,group=gid,extra_groups=[],env=_env(),cwd=ROOT,text=True,capture_output=True,timeout=10)
    assert result.returncode==0 and result.stdout.splitlines()[0]=='1' and int(result.stdout.splitlines()[1])>=10


def test_rpc_negatives(daemon):
    rpc,d,config,service,client,worker,gid=daemon
    for uid in (0,worker):
        proc,resp=rpc('project_get',uid=uid,project=P);assert proc.returncode==2 and resp is None
    proc,resp=rpc('project_get',expected=worker,project=P);assert proc.returncode==2 and resp is None
    error(rpc,'project_get','ACCESS_DENIED',project=OTHER)
    error(rpc,'project_get','INVALID_REQUEST',project=P,actor=A)
    error(rpc,'model_propose','ACCESS_DENIED',project=P)
    error(rpc,'unknown_method','INVALID_REQUEST',project=P)
    error(rpc,'stage_patch','ACCESS_DENIED',project=P,path='outside/file',replacement='x')
    error(rpc,'stage_patch','ACCESS_DENIED',project=P,path='src/file',replacement='api_key = secret-value')
    assert data(rpc,'workspace_head',project=P)['revision']==0


def test_worker_real_distinct_uid(identities):
    d,config,service,client,worker,gid=identities
    path=d/'worker/health.sock'
    proc=_start(worker,gid,'worker-health','--socket',path,'--group',gid,'--agent-uid',service)
    try:
        _ready(proc,path)
        result=_run(service,gid,'worker-probe','--socket',path,'--worker-uid',worker)
        assert result.returncode==0 and json.loads(result.stdout)=={'protocol':1,'execution_enabled':False}
        result=_run(client,gid,'worker-probe','--socket',path,'--worker-uid',worker)
        assert result.returncode==2
        result=_run(service,gid,'call','--socket',path,'--server-uid',worker,input=json.dumps({'operation':'execute','args':{}}))
        assert result.returncode==2 and json.loads(result.stdout)['error']=='EXECUTION_DISABLED'
        result=_run(service,gid,'call','--socket',path,'--server-uid',worker,input=json.dumps({'operation':'health','args':{'argv':['/usr/bin/make']}}))
        assert result.returncode==2 and json.loads(result.stdout)['error']=='EXECUTION_DISABLED'
    finally: _stop(proc)


def test_legacy_state_migration_not_adopted(offline):
    import sqlite3
    from sofia.adapters.outbound.storage.schema import APP_ID,MIGRATIONS,checksum
    conf,_,_=offline
    path=conf.state_dir/'state.sqlite3'
    with sqlite3.connect(path) as c:
        c.execute('CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, checksum TEXT NOT NULL)')
        for version,sqls in enumerate(MIGRATIONS[:3],1):
            for sql in sqls: c.execute(sql)
            c.execute('INSERT INTO schema_migrations VALUES(?,?)',(version,checksum(sqls)))
        c.execute(f'PRAGMA application_id={APP_ID}');c.execute('PRAGMA user_version=3')
    path.chmod(0o600)
    u=SQLiteUnitOfWork(conf.state_dir)
    with u.transaction():
        assert u._run('PRAGMA user_version',()).fetchone()==(len(MIGRATIONS),)
        assert u._run('SELECT count(*) FROM integration_binding',()).fetchone()==(0,)
    with service_lock(conf),pytest.raises(RevisionConflict): compose_offline(conf)


def test_invalid_workspace_state_dir(offline):
    conf,_,_=offline
    conf.state_dir.chmod(0o755)
    with pytest.raises(PersistenceError): initialize(conf)


def test_real_restart_and_preview(identities):
    from sofia.application.security import ProfileRule
    from sofia.domain import ActionKind
    d,config,service,client,worker,gid=identities
    assert _run(service,gid,'initialize','--config',config).returncode==0
    path=d/'run/control.sock'
    def rpc(op,**args):
        r=_run(client,gid,'call','--socket',path,'--server-uid',service,input=json.dumps({'operation':op,'args':args}))
        return r,json.loads(r.stdout) if r.stdout else None
    process=_start(service,gid,'serve','--config',config)
    try:
        _ready(process,path)
        task,action=make_patch(rpc)
        data(rpc,'pin',project=P,task=task,action=action)
        approval=data(rpc,'grant',project=P,task=task,action=action)['approval']
        assert data(rpc,'step',project=P,task=task,approval=approval)['results'][0]['outcome']=='pass'
        mem=data(rpc,'memory_append',project=P,task=task,source_digest=Digest.of(b'source').value,
                 content_digest=Digest.of(b'content').value,classification='hypothesis',revision=1)
        assert data(rpc,'memory_query',project=P)==[mem]
        preview=data(rpc,'task_create',project=P,goal='Build preview')['task']
        data(rpc,'begin_plan',project=P,task=preview)
        profile=ProfileRule.command(ActionKind.BUILD,'make',('/usr/bin/make',))
        plan=data(rpc,'accept_plan',project=P,task=preview,revision=1,actions=[{'kind':'build','depends_on':[],
                'payload':{'profile':'make','digest':profile.digest.value}}])
        aid=plan['actions'][0]['id'];data(rpc,'start',project=P,task=preview);data(rpc,'pin',project=P,task=preview,action=aid)
        grant=data(rpc,'grant',project=P,task=preview,action=aid)['approval']
        assert data(rpc,'step',project=P,task=preview,approval=grant)['results'][0]['outcome']=='skip'
    finally: _stop(process)
    assert not path.exists(), 'SIGTERM should clean only the socket owned by this listener'
    process=_start(service,gid,'serve','--config',config)
    try:
        _ready(process,path)
        assert data(rpc,'workspace_head',project=P)['revision']==1
        assert data(rpc,'task_get',project=P,task=task)['results'][0]['outcome']=='pass'
        assert data(rpc,'task_get',project=P,task=preview)['results'][0]['outcome']=='skip'
        assert data(rpc,'memory_query',project=P)==[mem]
        assert data(rpc,'report',project=P,action=action)['bytes']>0
    finally: _stop(process)


def test_offline_dispatch_with_simulated_identity(offline,monkeypatch):
    """No root needed: exercise real composition and SQLite via simulated identity.

    This is not a test of UID separation; the separate root harness proves that.
    """
    from sofia.adapters.inbound.unix_peer import UnixPeerVerifier
    from sofia.domain import ActorId, ApprovalId
    from sofia.integration.rpc import dispatch,handle
    from sofia.integration.protocol import request as check_request
    from threading import Thread
    conf,_,_=offline; initialize(conf)
    peer=object()
    monkeypatch.setattr(UnixPeerVerifier,'identify',lambda self,p: ActorId(UUID(int=1)) if p is peer or isinstance(p,socket.socket) else None)
    with service_lock(conf):
        gateway=compose_offline(conf)
        def invoke(op,**args):
            return dispatch(gateway,peer,check_request(request(op,**args)))
        def patch(path,content):
            staged=invoke('stage_patch',project=P,path=path,replacement=content)['digest']
            task=invoke('task_create',project=P,goal='Virtual patch')['task']
            invoke('begin_plan',project=P,task=task)
            plan=invoke('accept_plan',project=P,task=task,revision=1,actions=[{'kind':'apply_patch','depends_on':[],
                'payload':{'path':path,'expected':ABSENT.value,'patch':staged}}])
            action=plan['actions'][0]['id'];invoke('start',project=P,task=task)
            invoke('pin',project=P,task=task,action=action)
            return task,action,invoke('grant',project=P,task=task,action=action)['approval']
        t1,a1,g1=patch('src/a.asm','ld a, $01')
        t2,a2,g2=patch('src/b.asm','ld a, $02')
        assert invoke('step',project=P,task=t2,approval=g2)['results'][0]['outcome']=='pass'
        with pytest.raises(RevisionConflict): invoke('step',project=P,task=t1,approval=g1)
        u=SQLiteUnitOfWork(conf.state_dir)
        with u.transaction():
            assert u.approvals.get(ApprovalId(UUID(g1))).consumed_at is None
            assert u.tasks.get(TaskId(UUID(t1))).intent is None
        assert invoke('workspace_head',project=P)['revision']==1
        assert invoke('report',project=P,action=a2)['bytes']>0
        with pytest.raises(AccessDenied): invoke('stage_patch',project=P,path='outside/file',replacement='x')
        with pytest.raises(AccessDenied): invoke('stage_patch',project=P,path='src/file',replacement='api_key = secret-value')
        with pytest.raises(AccessDenied): invoke('model_propose',project=P)
        with pytest.raises(AccessDenied): invoke('project_get',project=OTHER)
        with pytest.raises(ProtocolError): invoke('project_get',project=P,uid=1000)
        with pytest.raises(AccessDenied): dispatch(gateway,object(),request('project_get',project=P))
        entry=invoke('memory_append',project=P,task=t2,revision=1,classification='fact',
                     source_digest=Digest.of(b'source').value,content_digest=Digest.of(b'content').value)
        assert invoke('memory_query',project=P)==[entry]
        # Actual socket framing, with simulated principal mapping for this unit.
        a,b=socket.socketpair()
        with a,b:
            th=Thread(target=handle,args=(b,gateway,{os.geteuid()}));th.start()
            send(a,request('task_get',project=P,task=t2));result=receive(a);th.join(3)
            assert not th.is_alive() and result['ok'] and result['data']['task']==t2
        # Unauthorized connection sends no application response.
        a,b=socket.socketpair()
        with a,b:
            handle(b,gateway,set());b.shutdown(socket.SHUT_RDWR)
            assert a.recv(1)==b''


def test_viewer_cannot_mutate(offline,monkeypatch):
    from sofia.adapters.inbound.unix_peer import UnixPeerVerifier
    from sofia.domain import ActorId
    conf,path,obj=offline
    obj['projects'][0]['members'][0]['roles']=['viewer'];path.write_text(json.dumps(obj))
    conf=cfg.load_config(path);initialize(conf)
    monkeypatch.setattr(UnixPeerVerifier,'identify',lambda self,p: ActorId(UUID(int=1)))
    with service_lock(conf):
        gateway=compose_offline(conf)
        assert dispatch(gateway,object(),request('workspace_head',project=P))['revision']==0
        with pytest.raises(AccessDenied): dispatch(gateway,object(),request('task_create',project=P,goal='denied'))
        with pytest.raises(AccessDenied): dispatch(gateway,object(),request('stage_patch',project=P,path='src/file',replacement='x'))


def test_real_rpc_replay_across_restart(identities):
    d,config,service,client,worker,gid=identities
    assert _run(service,gid,'initialize','--config',config).returncode==0
    path=d/'run/control.sock'; req=request('task_create',project=P,goal='Replay test')
    program=('import sys,json; from sofia.integration.rpc import call; '
             'print(json.dumps(call(sys.argv[1],int(sys.argv[2]),json.loads(sys.stdin.read()))))')
    def same_request():
        p=subprocess.run([sys.executable,'-c',program,str(path),str(service)],user=client,group=gid,
                         extra_groups=[],env=_env(),cwd=ROOT,text=True,input=json.dumps(req),capture_output=True,timeout=10)
        assert p.returncode==0,p.stderr
        return json.loads(p.stdout)
    process=_start(service,gid,'serve','--config',config)
    try:
        _ready(process,path);first=same_request();assert first['ok']
        assert same_request()['error']=='REQUEST_REPLAY'
    finally: _stop(process)
    process=_start(service,gid,'serve','--config',config)
    try:
        _ready(process,path);assert same_request()['error']=='REQUEST_REPLAY'
        result=_run(client,gid,'call','--socket',path,'--server-uid',service,
            input=json.dumps({'operation':'task_get','args':{'project':P,'task':first['data']['task']}}))
        assert result.returncode==0 and json.loads(result.stdout)['data']['task']==first['data']['task']
    finally: _stop(process)
