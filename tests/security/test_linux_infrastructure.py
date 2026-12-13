"""Local real Linux primitives + negative contracts, no untrusted host execution."""
import hashlib
import os
from pathlib import Path
import socket
import subprocess
import sys
from dataclasses import replace
from datetime import datetime, timezone, timedelta
from uuid import UUID
import pytest
from sofia.infrastructure.linux import filesystem, sandbox
from sofia.infrastructure.linux.filesystem import ReadOnlyRoot, IsolationError
from sofia.infrastructure.linux.peer import peer_credentials
from sofia.infrastructure.linux.preflight import status, checks, trusted_path
from sofia.infrastructure.linux.sandbox import WorkerConfig, Limits, SandboxWorker, command, _collect, _controls, snapshot_digest
from sofia.adapters.inbound.unix_peer import UnixPeerVerifier
from sofia.adapters.outbound.linux import BoundaryAuthorizer, LinuxExecutionAdapter, WorkspaceBinding
from sofia.adapters.outbound.fakes import MemoryUnitOfWork, FixedClock
from sofia.application.security import PolicyEngine, ProjectRules, Membership, Role, PathRule, ProfileRule
from sofia.application.dto import AuthorizedAction, Scope
from sofia.application.errors import SandboxUnavailable
from sofia.domain import (ProjectId, TaskId, ActionId, ActorId, ApprovalId, PolicyVersion, Project,
    ActionKind, Action, PathPayload, ProfilePayload, RelativePath, Digest, ResourceLimits, ExecutionIntent,
    Task, TaskState, Plan, Policy, Approval, Outcome)

pytestmark = pytest.mark.skipif(sys.platform != 'linux', reason='Linux-only kernel interfaces')


@pytest.fixture
def workspace(tmp_path):
    root = tmp_path / 'project'; root.mkdir()
    (root/'src').mkdir(); (root/'src'/'main.py').write_bytes(b'print(1)\n')
    (tmp_path/'outside').write_text('synthetic outside canary')
    with ReadOnlyRoot(root) as handle:
        yield root, handle


def test_read_real_file_and_expected_digest(workspace):
    _, handle = workspace
    data = b'print(1)\n'
    assert handle.read('src/main.py', 100, hashlib.sha256(data).hexdigest()) == data


@pytest.mark.parametrize('path',['','/etc/passwd','../outside','src/../../outside','src//main.py','src/./main.py','src/','src/\x00'])
def test_read_denies_escape(workspace,path):
    with pytest.raises(IsolationError): workspace[1].read(path, 100)


@pytest.mark.parametrize('mode',['link_file','link_directory','hardlink','fifo','directory','socket','missing','oversize','digest'])
def test_read_denies_special_and_mismatch(workspace,mode):
    root, handle = workspace
    p = root/'src'/'probe'; outside = root.parent/'outside'
    s = None
    if mode=='link_file': p.symlink_to(outside)
    elif mode=='link_directory': p.symlink_to(root.parent, target_is_directory=True)
    elif mode=='hardlink': os.link(outside,p)
    elif mode=='fifo': os.mkfifo(p)
    elif mode=='directory': p.mkdir()
    elif mode=='socket':
        s=socket.socket(socket.AF_UNIX); s.bind(str(p))
    elif mode=='oversize': p.write_bytes(b'x'*101)
    elif mode=='digest': p.write_bytes(b'a')
    try:
        with pytest.raises(IsolationError): handle.read('src/probe/outside' if mode=='link_directory' else 'src/probe',100,'0'*64 if mode=='digest' else None)
    finally:
        if s: s.close()


def test_root_fd_remains_pinned(workspace):
    root, handle = workspace
    moved = root.with_name('old'); root.rename(moved); root.mkdir(); (root/'src').mkdir(); (root/'src'/'main.py').write_text('replacement')
    assert handle.read('src/main.py',100)==b'print(1)\n'


def test_no_openat2_fallback(workspace,monkeypatch):
    monkeypatch.setattr(filesystem.platform,'machine',lambda:'unsupported')
    with pytest.raises(IsolationError): workspace[1].read('src/main.py',100)


@pytest.mark.parametrize('limit',[0,-1,True,16*1024*1024+1])
def test_invalid_read_limit(workspace,limit):
    with pytest.raises(IsolationError): workspace[1].read('src/main.py',limit)


def test_closed_root(workspace):
    workspace[1].close()
    with pytest.raises(IsolationError): workspace[1].read('src/main.py',100)


def test_real_unix_peer_credentials():
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as listener:
        # socketpair uses actual kernel SO_PEERCRED, no fabricated UID.
        one,two=socket.socketpair()
        with one,two:
            cred=peer_credentials(one)
            assert (cred.pid,cred.uid,cred.gid)==(os.getpid(),os.getuid(),os.getgid())
        with pytest.raises(IsolationError): peer_credentials(listener)


def test_peer_mapping_and_root_denial():
    actor=ActorId(UUID(int=2)); uid=os.getuid()
    verifier=UnixPeerVerifier(((uid or 1000,actor),))
    one,two=socket.socketpair()
    with one,two:
        assert verifier.identify(one)==(actor if uid else None)
        assert UnixPeerVerifier(()).identify(one) is None
    assert verifier.identify({'uid': uid or 1000}) is None


@pytest.mark.parametrize('mapping', [((0,ActorId(UUID(int=2))),), ((1,ActorId(UUID(int=2))),(1,ActorId(UUID(int=3)))), ((True,ActorId(UUID(int=2))),)])
def test_invalid_uid_mapping(mapping):
    with pytest.raises(ValueError): UnixPeerVerifier(mapping)


def test_tcp_and_datagram_not_peer():
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as tcp, socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as dgram:
        for sock in (tcp,dgram):
            with pytest.raises(IsolationError): peer_credentials(sock)


@pytest.fixture
def config(tmp_path):
    return WorkerConfig(1001,1002,1002,tmp_path/'image',tmp_path/'snapshot',tmp_path/'cgroup','0'*64,tmp_path/'bwrap')


@pytest.fixture
def limits(): return Limits(2,128,100,4096,16,1048576)


def test_worker_preflight_fail_closed(config,limits,monkeypatch):
    def forbidden(*args,**kwargs): pytest.fail('must not spawn anything')
    monkeypatch.setattr(sandbox.subprocess,'Popen',forbidden)
    with pytest.raises(IsolationError): SandboxWorker(config).run(('/usr/bin/make',),limits)


def test_worker_rejects_root_and_shared_identity(config):
    for agent,worker,gid in [(0,0,0),(1001,1001,1001),(0,1002,1002)]:
        r=checks(agent,worker,gid,config.bubblewrap,config.rootfs,config.snapshot,config.cgroup)
        assert not next(c.ok for c in r if c.name=='separate_nonroot_worker')
    assert not trusted_path(config.bubblewrap,directory=False)


def test_command_is_closed_environment(config,limits):
    args=command(config,('/usr/bin/make','test'),limits)
    for flag in ('--unshare-user','--unshare-pid','--unshare-net','--unshare-ipc','--unshare-uts','--unshare-cgroup','--disable-userns','--clearenv','--new-session','--die-with-parent'):
        assert flag in args
    assert '--share-net' not in args and '--bind' not in args and '--unshare-user-try' not in args
    assert args[args.index('--cap-drop')+1]=='ALL'
    assert args[args.index('--size')+1]==str(limits.disk)
    assert args[-2:]==('/usr/bin/make','test')
    assert args.count('--ro-bind')==2
    assert _controls(limits)=={'memory.max':'134217728','memory.swap.max':'0','memory.oom.group':'1','pids.max':'16','cpu.max':'100000 100000'}


@pytest.mark.parametrize('argv',[(),('make',),('/bin/sh',),('/usr/bin/sudo',),('/usr/bin/bash',),('/usr/bin/python3','-c','x'),('/usr/bin/make','../../outside'),('/usr/bin/make','x;ls'),('/usr/bin/make','x\x00'),['/usr/bin/make']])
def test_bad_commands(config,limits,argv):
    with pytest.raises(IsolationError): command(config,argv,limits)


@pytest.mark.parametrize('change',[{'timeout':0},{'memory':1},{'cpu':0},{'output':0},{'processes':1},{'disk':1},{'timeout':True}])
def test_invalid_worker_limits(limits,change):
    with pytest.raises(IsolationError): replace(limits,**change)


def _test_process(code,limits):
    # Trusted fixed Python fixture ONLY; exercises output collector, not isolation.
    with subprocess.Popen([sys.executable,'-I','-S','-c',code],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,stdin=subprocess.DEVNULL,env={}) as proc:
        try: return _collect(proc,limits)
        finally:
            if proc.poll() is None: proc.kill()
            proc.wait()


def test_actual_bounded_output_collector(limits):
    r=_test_process("print('fixture')",limits)
    assert (r.status,r.exit_code,r.output_size,r.output_sha256)==('pass',0,8,hashlib.sha256(b'fixture\n').hexdigest())


def test_actual_output_limit(limits):
    r=_test_process("print('x'*8192)",limits)
    assert r.status=='output_limit' and r.output_size==4096


def test_actual_timeout(limits):
    r=_test_process('import time; time.sleep(3)',replace(limits,timeout=1))
    assert r.status=='timeout' and r.exit_code is None


def test_actual_exit_nonzero(limits):
    assert _test_process('raise SystemExit(7)',limits).status=='error'


def test_system_status_no_secrets(monkeypatch):
    monkeypatch.setenv('SOFIA_TEST_SECRET','synthetic-canary')
    assert set(status())=={'kernel','architecture','python','system','cpu_count'}
    assert 'synthetic-canary' not in repr(status())


def uid(cls,n): return cls(UUID(int=n))


def make_spec(workspace,kind=ActionKind.READ_FILE):
    project=Project(uid(ProjectId,1),'registered',PolicyVersion(1)); actor=uid(ActorId,2); task_id=uid(TaskId,3)
    clock=FixedClock(datetime(2026,12,13,tzinfo=timezone.utc)); D=Digest.of(b'profile')
    build=ProfileRule.command(ActionKind.BUILD,'build',('/usr/bin/make','test'))
    profiles=(build,ProfileRule(ActionKind.SYSTEM_STATUS,'status',D))
    if kind is ActionKind.READ_FILE: payload=PathPayload(RelativePath('src/main.py'))
    elif kind is ActionKind.BUILD: payload=ProfilePayload('build',build.digest)
    elif kind is ActionKind.SYSTEM_STATUS: payload=ProfilePayload('status',D)
    else: payload=ProfilePayload('unsupported',D)
    action=Action(uid(ActionId,4),task_id,project.id,kind,payload)
    engine=PolicyEngine((ProjectRules(project.id,project.policy_version,(Membership(actor,frozenset({Role.OPERATOR,Role.APPROVER})),),
        (PathRule(RelativePath('src'),frozenset({ActionKind.READ_FILE})),),profiles,frozenset({build.argv})),))
    uow=MemoryUnitOfWork([project],[Policy(project.id,project.policy_version,actor,frozenset(ActionKind))])
    approval_id=uid(ApprovalId,5) if kind is ActionKind.BUILD else None
    limits=ResourceLimits(30,128,100)
    proof=Digest.canonical({'actor':str(actor),'project':str(project.id),'action':action.digest.value,'policy':1,
        'approval':str(approval_id) if approval_id else None,'limits':[limits.timeout_seconds,limits.memory_mib,limits.cpu_percent,limits.output_bytes,limits.max_processes,limits.disk_bytes]})
    intent=ExecutionIntent(action.id,action.digest,proof)
    task=Task(task_id,project.id,'synthetic',TaskState.RUNNING,plan=Plan(task_id,project.id,1,(action,)),intent=intent)
    with uow.transaction():
        uow.tasks.add(task); uow.intents.add(task_id,intent)
        if approval_id:
            now=clock.now(); uow.approvals.add(Approval(approval_id,actor,project.id,action.id,action.digest,project.policy_version,now,now+timedelta(seconds=30),now))
    spec=AuthorizedAction(Scope(actor,project.id),action,project.policy_version,proof,limits,approval_id)
    auth=BoundaryAuthorizer(uow,clock,engine)
    adapter=LinuxExecutionAdapter(auth,(WorkspaceBinding(project.id,project.root_id,workspace[1]),))
    return adapter,uow,clock,spec,intent,project,auth


def test_real_read_after_authorization(workspace):
    adapter,_,_,spec,intent,_,_=make_spec(workspace)
    if os.getuid()==0:
        with pytest.raises(SandboxUnavailable): adapter.start(spec)
        return
    result=adapter.start(spec)
    assert result.outcome is Outcome.PASS and result.evidence==Digest.of(b'print(1)\n')
    assert adapter.inspect(intent)==result
    assert adapter.inspect(replace(intent,authorization_evidence=Digest.of(b'other'))) is None
    assert not adapter.stop(None).stopped
    with pytest.raises(SandboxUnavailable): adapter.start(spec)


def test_authorized_status(workspace):
    adapter,_,_,spec,_,_,_=make_spec(workspace,ActionKind.SYSTEM_STATUS)
    if os.getuid()==0:
        with pytest.raises(SandboxUnavailable): adapter.start(spec)
    else:
        assert adapter.start(spec).outcome is Outcome.PASS


@pytest.mark.parametrize('mutation',['proof','scope','policy','limits','approval','action','intent','stored_intent','root_id'])
def test_boundary_rejects_forged_records(workspace,mutation):
    adapter,uow,_,spec,intent,project,auth=make_spec(workspace)
    if mutation=='proof': spec=replace(spec,evidence=Digest.of(b'wrong'))
    elif mutation=='scope': spec=replace(spec,scope=Scope(uid(ActorId,99),project.id))
    elif mutation=='policy': spec=replace(spec,policy_version=PolicyVersion(2))
    elif mutation=='limits': spec=replace(spec,limits=ResourceLimits(31,128,100))
    elif mutation=='approval': spec=replace(spec,approval_id=uid(ApprovalId,99))
    elif mutation=='action': spec=replace(spec,action=replace(spec.action,payload=PathPayload(RelativePath('src/other'))))
    elif mutation=='intent':
        with uow.transaction():
            t=uow.tasks.get(spec.action.task_id); uow.tasks.data[t.id]=replace(t,intent=None)
    elif mutation=='stored_intent':
        with uow.transaction(): uow.intents.data.clear()
    elif mutation=='root_id': adapter=LinuxExecutionAdapter(auth,(WorkspaceBinding(project.id,'other',workspace[1]),))
    with pytest.raises(SandboxUnavailable): adapter.start(spec)
    assert adapter.inspect(intent) is None


@pytest.mark.parametrize('mutation',['missing_worker','expired','revoked','unconsumed','wrong_digest'])
def test_build_denied_or_no_worker(workspace,mutation):
    adapter,uow,clock,spec,intent,_,auth=make_spec(workspace,ActionKind.BUILD)
    if mutation=='missing_worker': assert auth.verify(spec)[1]==('/usr/bin/make','test')
    elif mutation=='expired': clock.value+=timedelta(seconds=30)
    else:
        with uow.transaction():
            before=uow.approvals.get(spec.approval_id)
            after=replace(before,revoked=True) if mutation=='revoked' else replace(before,consumed_at=None) if mutation=='unconsumed' else replace(before,action_digest=Digest.of(b'wrong'))
            uow.approvals.replace(before,after)
    with pytest.raises(SandboxUnavailable): adapter.start(spec)
    assert adapter.inspect(intent) is None


def test_unsupported_push_never_dispatches(workspace):
    adapter,_,_,spec,intent,_,_=make_spec(workspace,ActionKind.GIT_PUSH)
    with pytest.raises(SandboxUnavailable): adapter.start(spec)
    assert adapter.inspect(intent) is None


def test_snapshot_digest_and_links(tmp_path):
    p=tmp_path/'snapshot';p.mkdir();(p/'one').write_text('one')
    if os.getuid()!=0:
        with pytest.raises(IsolationError): snapshot_digest(p)
        return
    d=snapshot_digest(p); assert len(d)==64
    (p/'one').write_text('two'); assert snapshot_digest(p)!=d
    (p/'link').symlink_to(p/'one')
    with pytest.raises(IsolationError): snapshot_digest(p)


def test_accepted_unix_connection(tmp_path):
    endpoint=tmp_path/'s'
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as server, socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as client:
        server.bind(str(endpoint)); server.listen(1); client.connect(str(endpoint))
        conn,_=server.accept()
        with conn:
            assert peer_credentials(conn).uid==os.getuid()
        with pytest.raises(IsolationError): peer_credentials(server)


def test_snapshot_root_symlink_rejected(tmp_path):
    d=tmp_path/'actual'; d.mkdir(); alias=tmp_path/'alias'; alias.symlink_to(d,target_is_directory=True)
    with pytest.raises(IsolationError): snapshot_digest(alias)


def test_cgroup_cleanup_control_contract(tmp_path):
    # Regular-file simulation only: checks use of cgroup.kill and populated gate.
    (tmp_path/'cgroup.kill').write_text('0'); (tmp_path/'cgroup.events').write_text('populated 0\nfrozen 0\n')
    sandbox._kill_and_confirm(tmp_path)
    assert (tmp_path/'cgroup.kill').read_text()=='1' and sandbox._empty(tmp_path)
    (tmp_path/'cgroup.events').write_text('populated 1\nfrozen 0\n')
    assert not sandbox._empty(tmp_path)


def test_cgroup_cleanup_timeout_is_not_success(tmp_path,monkeypatch):
    (tmp_path/'cgroup.kill').write_text('0'); (tmp_path/'cgroup.events').write_text('populated 1\n')
    ticks=iter([0,4]); monkeypatch.setattr(sandbox.time,'monotonic',lambda:next(ticks))
    with pytest.raises(IsolationError,match='cleanup unconfirmed'): sandbox._kill_and_confirm(tmp_path)


def test_diagnostic_openat2():
    from sofia.infrastructure.linux.__main__ import _openat2_available
    assert _openat2_available()


def test_snapshot_digest_wrong_type_and_missing(tmp_path):
    with pytest.raises(OSError): snapshot_digest(tmp_path/'missing')
    f=tmp_path/'file'; f.write_text('x')
    with pytest.raises(IsolationError): snapshot_digest(f)


def test_listener_provisioned_permissions(tmp_path):
    from sofia.infrastructure.linux.peer import unix_listener
    d=tmp_path/'private'; d.mkdir(mode=0o750); d.chmod(0o750); endpoint=d/'sock'
    if os.geteuid()==0:
        with pytest.raises(IsolationError):
            with unix_listener(endpoint,1000): pytest.fail('root must not bind')
        return
    with unix_listener(endpoint,os.getgid()) as server:
        assert endpoint.stat().st_mode & 0o777==0o660
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as client:
            client.connect(str(endpoint)); conn,_=server.accept()
            with conn: assert peer_credentials(conn).uid==os.getuid()
    assert not endpoint.exists()


def test_listener_preserves_existing_file(tmp_path):
    from sofia.infrastructure.linux.peer import unix_listener
    d=tmp_path/'private'; d.mkdir(mode=0o750); d.chmod(0o750); endpoint=d/'sock'; endpoint.write_text('canary')
    with pytest.raises((OSError,IsolationError)):
        with unix_listener(endpoint,os.getgid() or 1000): pytest.fail('must not replace file')
    assert endpoint.read_text()=='canary'


def test_listener_rejects_writable_dir(tmp_path):
    from sofia.infrastructure.linux.peer import unix_listener
    d=tmp_path/'unsafe';d.mkdir();d.chmod(0o777)
    with pytest.raises(IsolationError):
        with unix_listener(d/'sock',os.getgid() or 1000): pytest.fail('unsafe directory')
    assert not (d/'sock').exists()


def test_technical_modules_have_no_core_imports():
    import ast
    root=Path(__file__).resolve().parents[2]/'src/sofia'
    for layer in ('infrastructure','application','domain'):
        forbidden={'infrastructure':('sofia.domain','sofia.application','sofia.adapters','sofia.bootstrap'),
                   'application':('sofia.infrastructure','sofia.adapters','sofia.bootstrap'),
                   'domain':('sofia.application','sofia.infrastructure','sofia.adapters','sofia.bootstrap')}[layer]
        for p in (root/layer).rglob('*.py'):
            for node in ast.walk(ast.parse(p.read_text())):
                imports=([a.name for a in node.names] if isinstance(node,ast.Import) else
                         [node.module] if isinstance(node,ast.ImportFrom) and node.level==0 and node.module else [])
                assert not any(name==prefix or name.startswith(prefix+'.') for name in imports for prefix in forbidden),p
