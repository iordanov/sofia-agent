"""Real SQLite development effects; no worker/API/host Git invocation."""
from dataclasses import replace
from datetime import datetime, timezone
import json
from uuid import UUID
import pytest
from sofia.domain import (Project, ProjectId, PolicyVersion, ActorId, TaskId, ActionId,
    ActionKind, Action, PathPayload, ProfilePayload, RelativePath, Digest, Policy, Plan,
    TaskState, Outcome, ResourceLimits, ExecutionIntent)
from sofia.domain.errors import AccessDenied, RevisionConflict
from sofia.application.dto import Scope
from sofia.application.errors import PersistenceError, NotFound, SandboxUnavailable
from sofia.application.security import PolicyEngine, ProjectRules, Membership, Role, ProfileRule, PathRule
from sofia.application.services.security import SecurityService
from sofia.adapters.outbound.fakes import FixedClock, SequentialIds, FakeModel
from sofia.adapters.outbound.linux import BoundaryAuthorizer
from sofia.adapters.outbound.storage import SQLiteUnitOfWork
from sofia.adapters.outbound.development import ABSENT, VirtualWorkspace, DevelopmentEngine, OfflineValidator
from sofia.bootstrap import _compose


def uid(cls, n): return cls(UUID(int=n))
P=Project(uid(ProjectId,1),'virtual',PolicyVersion(1))
Q=Project(uid(ProjectId,2),'other',PolicyVersion(1))
A=uid(ActorId,3)
S=Scope(A,P.id)
NOW=datetime(2026,12,13,tzinfo=timezone.utc)
ALL=frozenset({ActionKind.READ_FILE, ActionKind.APPLY_PATCH, ActionKind.DELETE, ActionKind.RESTORE, ActionKind.BUILD, ActionKind.TEST, ActionKind.GIT_COMMIT})
BUILD=ProfileRule.command(ActionKind.BUILD,'make',('/usr/bin/make',))
TEST=ProfileRule.command(ActionKind.TEST,'test',('/usr/bin/python','-m','pytest'))


class Env:
    def __init__(self,tmp_path):
        d=tmp_path/'state'; d.mkdir(mode=0o700)
        self.u=SQLiteUnitOfWork(d)
        for p in (P,Q): self.u.register(p,(Policy(p.id,p.policy_version,A,ALL),))
        self.clock=FixedClock(NOW); self.ids=SequentialIds()
        self.files={'src/main.asm':b'old','src/other.asm':b'keep'}
        from sofia.adapters.outbound.development.manifest import encode_snapshot
        self.base=Digest.of(encode_snapshot(self.files))
        self.engine=PolicyEngine(tuple(ProjectRules(p.id,p.policy_version,
            (Membership(A,frozenset({Role.OPERATOR,Role.APPROVER})),),
            paths=(PathRule(RelativePath('src'),frozenset({ActionKind.READ_FILE,ActionKind.APPLY_PATCH,ActionKind.DELETE})),),
            profiles=(BUILD,TEST,ProfileRule(ActionKind.RESTORE,'base',self.base),ProfileRule(ActionKind.GIT_COMMIT,'preview',self.base)),
            commands=frozenset({BUILD.argv,TEST.argv})) for p in (P,Q)))
        self.bind(self.u)
        assert self.w.seed(P.id,self.files)==self.base
        self.w.seed(Q.id,{'src/main.asm':b'other project'})
    def bind(self,u):
        self.u=u; self.auth=BoundaryAuthorizer(u,self.clock,self.engine)
        self.w=VirtualWorkspace(u,self.auth); self.runner=DevelopmentEngine(self.w)
        self.app=_compose(u,self.clock,self.ids,self.runner,OfflineValidator(),FakeModel(u),ResourceLimits(30,128,100),SecurityService(u,self.engine))
    def make(self,kind,payload,scope=S):
        t=self.app.tasks.create(scope,'development goal'); self.app.tasks.begin_plan(scope,t.id)
        a=Action(ActionId(self.ids.new()),t.id,scope.project,kind,payload)
        self.app.tasks.accept_plan(scope,t.id,Plan(t.id,scope.project,1,(a,)))
        self.app.tasks.start(scope,t.id)
        return a
    def run(self,a,scope=S,pin=True):
        if pin: self.w.pin(scope,a)
        t=self.app.development.step(scope,a.task_id)
        if t.state is TaskState.WAITING_APPROVAL:
            approval=self.app.approvals.grant(scope,a.task_id,a.id)
            t=self.app.development.step(scope,a.task_id,approval.id)
        return t
    def get(self,project=P.id):
        with self.u.transaction():
            revision,digest=self.w.head(project)
            return revision,digest,self.w.snapshot(project,digest)
    def report(self,a):
        with self.u.transaction(): return json.loads(self.w.report(a.project_id,a.id))
    def patch(self,path='src/main.asm',data=b'new',expected=Digest.of(b'old')):
        p=RelativePath(path); digest=self.w.stage_patch(S,p,data)
        return self.make(ActionKind.APPLY_PATCH,PathPayload(p,expected,digest))

@pytest.fixture
def e(tmp_path): return Env(tmp_path)


def test_patch_commit_and_restart(e):
    a=e.patch(); t=e.run(a)
    assert t.results[0].outcome is Outcome.PASS
    rev,head,files=e.get(); assert rev==1 and files['src/main.asm']==b'new' and head!=e.base
    assert e.get(Q.id)[2]['src/main.asm']==b'other project'
    report=e.report(a); assert report['before']==e.base.value and report['after']==head.value
    with e.u.transaction():
        raw=e.w.report(P.id,a.id); intent=e.u.intents.get(a.task_id,a.id)
        assert t.results[0].artifacts[0].digest==Digest.of(raw)
    e.bind(SQLiteUnitOfWork(e.u.directory))
    assert e.get()[1]==head and e.runner.inspect(intent)==t.results[0]


def test_create_empty_file_and_delete(e):
    a=e.patch('src/empty.asm',b'',ABSENT); assert e.run(a).results[0].outcome is Outcome.PASS
    assert e.get()[2]['src/empty.asm']==b''
    b=e.make(ActionKind.DELETE,PathPayload(RelativePath('src/empty.asm'),Digest.of(b'')))
    assert e.run(b).results[0].outcome is Outcome.PASS and 'src/empty.asm' not in e.get()[2]


def test_read_report_and_no_validation(e):
    a=e.make(ActionKind.READ_FILE,PathPayload(RelativePath('src/main.asm'),Digest.of(b'old')))
    t=e.run(a); assert t.results[0].outcome is Outcome.PASS
    assert e.report(a)['details']['content_digest']==Digest.of(b'old').value
    assert e.app.development.validate(S,t.id).state is TaskState.VALIDATING


def test_restore_and_monotonic_revision(e):
    assert e.run(e.patch()).results[0].outcome is Outcome.PASS
    a=e.make(ActionKind.RESTORE,ProfilePayload('base',e.base)); assert e.run(a).results[0].outcome is Outcome.PASS
    assert e.get()==(2,e.base,e.files)

@pytest.mark.parametrize('kind,profile,digest',[(ActionKind.BUILD,'make',BUILD.digest),(ActionKind.TEST,'test',TEST.digest),(ActionKind.GIT_COMMIT,'preview',None)])
def test_preview_never_passes(e,kind,profile,digest):
    if kind is ActionKind.GIT_COMMIT:
        assert e.run(e.patch()).results[0].outcome is Outcome.PASS
    a=e.make(kind,ProfilePayload(profile,digest or e.base)); t=e.run(a)
    assert t.results[0].outcome is Outcome.SKIP and not t.results[0].artifacts
    assert e.report(a)['details']['executed'] is False
    assert e.app.development.validate(S,t.id).state is TaskState.VALIDATING
    if kind is ActionKind.GIT_COMMIT: assert e.report(a)['details']['changes'][0]['path']=='src/main.asm'


def test_missing_approval(e):
    a=e.patch(); e.w.pin(S,a)
    assert e.app.development.step(S,a.task_id).state is TaskState.WAITING_APPROVAL
    assert e.get()[0]==0


def test_no_pin(e):
    a=e.patch(); t=e.run(a,pin=False)
    assert t.state is TaskState.PAUSED and t.results[0].outcome is Outcome.UNKNOWN and e.get()[0]==0
    with e.u.transaction(): assert e.u._run('SELECT count(*) FROM dispatch_claims',()).fetchone()==(0,)


def test_stale_pin(e):
    a=e.patch(); e.w.pin(S,a)
    b=e.patch('src/other.asm',b'changed',Digest.of(b'keep')); assert e.run(b).results[0].outcome is Outcome.PASS
    assert e.run(a,pin=False).results[0].outcome is Outcome.UNKNOWN
    assert e.get()[2]['src/main.asm']==b'old'


def test_patch_base_mismatch(e):
    a=e.patch(); assert e.run(e.patch('src/other.asm',b'changed',Digest.of(b'keep'))).results[0].outcome is Outcome.PASS
    assert e.run(a).results[0].outcome is Outcome.UNKNOWN and e.get()[0]==1


def test_patch_wrong_target(e):
    patch=e.w.stage_patch(S,RelativePath('src/main.asm'),b'x')
    a=e.make(ActionKind.APPLY_PATCH,PathPayload(RelativePath('src/other.asm'),Digest.of(b'keep'),patch))
    assert e.run(a).results[0].outcome is Outcome.UNKNOWN and e.get()[0]==0


def test_wrong_file_digest(e):
    a=e.patch(expected=Digest.of(b'not old'))
    assert e.run(a).results[0].outcome is Outcome.UNKNOWN and e.get()[0]==0


def test_cross_project_patch(e):
    patch=e.w.stage_patch(S,RelativePath('src/main.asm'),b'x')
    with e.u.transaction(),pytest.raises(NotFound): e.w.patch(Q.id,patch)


def test_cross_project_pin(e):
    a=e.patch()
    with pytest.raises(AccessDenied): e.w.pin(Scope(A,Q.id),a)


def test_double_pin(e):
    a=e.patch(); e.w.pin(S,a)
    with pytest.raises(RevisionConflict): e.w.pin(S,a)


def test_duplicate_seed(e):
    with pytest.raises(RevisionConflict): e.w.seed(P.id,{'src/x':b'new'})


def test_report_tampering(e):
    a=e.patch(); e.run(a)
    with e.u.transaction(): e.u._run('UPDATE dev_reports SET body=? WHERE action=?',(b'{}',str(a.id)))
    with e.u.transaction(),pytest.raises(PersistenceError): e.w.report(P.id,a.id)


def test_snapshot_tampering(e):
    with e.u.transaction(): e.u._run('UPDATE dev_snapshots SET body=? WHERE project=? AND digest=?',(b'{}',str(P.id),e.base.value))
    with e.u.transaction(),pytest.raises(PersistenceError): e.w.snapshot(P.id,e.base)


def test_patch_tampering(e):
    a=e.patch()
    with e.u.transaction(): e.u._run('UPDATE dev_patches SET body=? WHERE digest=?',(b'{}',a.payload.patch_digest.value))
    assert e.run(a).results[0].outcome is Outcome.UNKNOWN and e.get()[0]==0


def test_observation_failure_rolls_back(e):
    a=e.patch(); e.w.pin(S,a)
    with e.u.transaction(): e.u._run("CREATE TRIGGER fail_dev BEFORE INSERT ON execution_observations BEGIN SELECT RAISE(ABORT,'failure'); END",())
    assert e.run(a,pin=False).results[0].outcome is Outcome.UNKNOWN and e.get()[0]==0
    with e.u.transaction():
        assert e.u._run('SELECT count(*) FROM dev_reports',()).fetchone()==(0,)
        assert e.u._run('SELECT count(*) FROM dispatch_claims',()).fetchone()==(0,)


def test_denied_staging(e):
    with pytest.raises(AccessDenied): e.w.stage_patch(S,RelativePath('outside/x'),b'no')


def test_no_guard_mutation(e):
    with e.u.transaction(),pytest.raises(Exception): e.w.advance(P.id,0,e.base,{})


def test_report_scope(e):
    a=e.patch(); e.run(a)
    with e.u.transaction(),pytest.raises(NotFound): e.w.report(Q.id,a.id)


def test_stop_and_inspect_invalid(e):
    assert not e.runner.stop(None).stopped and e.runner.inspect(None) is None
    with pytest.raises(SandboxUnavailable): e.runner.start(None)


def test_recovery_rejects_tampered_report(e):
    a=e.patch(); e.run(a)
    with e.u.transaction():
        intent=e.u.intents.get(a.task_id,a.id)
        e.u._run('UPDATE dev_reports SET body=?,digest=? WHERE action=?',(b'{}',Digest.of(b'{}').value,str(a.id)))
    with pytest.raises(PersistenceError): e.runner.inspect(intent)


def test_replay_during_same_dispatch(e):
    a=e.patch(); e.w.pin(S,a)
    original=e.runner.start
    def twice(spec):
        result=original(spec)
        with pytest.raises(SandboxUnavailable): original(spec)
        return result
    e.runner.start=twice
    assert e.run(a,pin=False).results[0].outcome is Outcome.PASS
    assert e.get()[0]==1
    with e.u.transaction(): assert e.u._run('SELECT count(*) FROM dev_reports',()).fetchone()==(1,)


def test_stale_revision_even_after_restore_same_digest(e):
    a=e.patch(); e.w.pin(S,a)
    e.run(e.patch('src/other.asm',b'changed',Digest.of(b'keep')))
    e.run(e.make(ActionKind.RESTORE,ProfilePayload('base',e.base)))
    assert e.get()[:2]==(2,e.base)
    assert e.run(a,pin=False).results[0].outcome is Outcome.UNKNOWN


def test_restore_obeys_path_policy(e):
    e.run(e.patch())
    rules=e.engine.rules_for(P.id)
    restricted=replace(rules,paths=(PathRule(RelativePath('src'),frozenset({ActionKind.READ_FILE})),))
    e.engine=PolicyEngine((restricted,e.engine.rules_for(Q.id))); e.bind(e.u)
    a=e.make(ActionKind.RESTORE,ProfilePayload('base',e.base))
    assert e.run(a).results[0].outcome is Outcome.UNKNOWN
    assert e.get()[2]['src/main.asm']==b'new'


def test_forged_pin_actor(e):
    a=e.patch(); e.w.pin(S,a)
    with e.u.transaction(): e.u._run('UPDATE dev_pins SET actor=? WHERE action=?',(str(uid(ActorId,99)),str(a.id)))
    assert e.run(a,pin=False).results[0].outcome is Outcome.UNKNOWN
    assert e.get()[0]==0


def test_forged_pin_policy_version(e):
    a=e.patch(); e.w.pin(S,a)
    with e.u.transaction(): e.u._run('UPDATE dev_pins SET policy_version=2 WHERE action=?',(str(a.id),))
    assert e.run(a,pin=False).results[0].outcome is Outcome.UNKNOWN


def test_storage_limit(e):
    e.app=_compose(e.u,e.clock,e.ids,e.runner,OfflineValidator(),FakeModel(e.u),ResourceLimits(30,128,100,disk_bytes=8),SecurityService(e.u,e.engine))
    a=e.patch(data=b'x'*10)
    assert e.run(a).results[0].outcome is Outcome.UNKNOWN and e.get()[0]==0


def test_preview_blocks_dependency(e):
    t=e.app.tasks.create(S,'build and test'); e.app.tasks.begin_plan(S,t.id)
    a=Action(ActionId(e.ids.new()),t.id,P.id,ActionKind.BUILD,ProfilePayload('make',BUILD.digest))
    b=Action(ActionId(e.ids.new()),t.id,P.id,ActionKind.TEST,ProfilePayload('test',TEST.digest),(a.id,))
    e.app.tasks.accept_plan(S,t.id,Plan(t.id,P.id,1,(a,b))); e.app.tasks.start(S,t.id)
    result=e.run(a)
    assert result.results[0].outcome is Outcome.SKIP and result.ready_actions()==()


def test_backup_inspection_cannot_stage(e,tmp_path):
    backup=tmp_path/'backup'; backup.mkdir(mode=0o700)
    e.u.backup(backup); e.bind(SQLiteUnitOfWork(backup))
    assert e.get()[1]==e.base
    with pytest.raises(PersistenceError): e.w.stage_patch(S,RelativePath('src/main.asm'),b'x')


def test_patch_quota(e):
    for i in range(64): e.w.stage_patch(S,RelativePath('src/main.asm'),str(i).encode())
    # Idempotent storage of identical bytes consumes no extra capacity.
    e.w.stage_patch(S,RelativePath('src/main.asm'),b'0')
    with pytest.raises(PersistenceError): e.w.stage_patch(S,RelativePath('src/main.asm'),b'overflow')


def test_unknown_blocks_other_task(e):
    a=e.patch(expected=Digest.of(b'incorrect')); b=e.make(ActionKind.READ_FILE,PathPayload(RelativePath('src/main.asm')))
    e.run(a); e.w.pin(S,b)
    from sofia.domain.errors import InvalidTransition
    with pytest.raises(InvalidTransition): e.app.development.step(S,b.task_id)


def test_migrate_v2_preserves_existing_state(tmp_path):
    import sqlite3
    from sofia.adapters.outbound.storage.schema import APP_ID, MIGRATIONS, checksum
    from sofia.adapters.outbound.storage.codec import encode
    d=tmp_path/'legacy'; d.mkdir(mode=0o700); f=d/'state.sqlite3'; f.touch(mode=0o600)
    with sqlite3.connect(f) as c:
        c.execute('CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, checksum TEXT NOT NULL)')
        for version, migration in enumerate(MIGRATIONS[:2],1):
            for sql in migration: c.execute(sql)
            c.execute('INSERT INTO schema_migrations VALUES(?,?)',(version,checksum(migration)))
        c.execute(f'PRAGMA application_id={APP_ID}'); c.execute('PRAGMA user_version=2')
        c.execute('INSERT INTO projects VALUES(?,?)',(str(P.id),encode(P)))
    u=SQLiteUnitOfWork(d)
    with u.transaction():
        assert u.projects.get(P.id)==P
        assert u._run('PRAGMA user_version',()).fetchone()==(len(MIGRATIONS),)
        assert u._run('SELECT count(*) FROM dev_heads',()).fetchone()==(0,)
        assert u._run('SELECT version,checksum FROM schema_migrations ORDER BY version',()).fetchall()==[(i,checksum(m)) for i,m in enumerate(MIGRATIONS,1)]


def test_recovery_after_result_commit_before_task_update(e):
    a=e.patch(); e.w.pin(S,a)
    original=e.runner.start
    def lose_reply(spec):
        original(spec)
        raise RuntimeError('Simulated lost reply after commit')
    e.runner.start=lose_reply
    t=e.run(a,pin=False)
    assert t.state is TaskState.PAUSED and t.results[0].outcome is Outcome.UNKNOWN
    assert e.get()[2]['src/main.asm']==b'new'
    e.bind(SQLiteUnitOfWork(e.u.directory))
    t=e.app.recovery.recover(S,a.task_id)
    assert t.results[0].outcome is Outcome.PASS and e.get()[0]==1


def test_missing_virtual_read(e):
    a=e.make(ActionKind.READ_FILE,PathPayload(RelativePath('src/missing')))
    assert e.run(a).results[0].outcome is Outcome.UNKNOWN


def test_delete_absent(e):
    a=e.make(ActionKind.DELETE,PathPayload(RelativePath('src/missing'),ABSENT))
    assert e.run(a).results[0].outcome is Outcome.UNKNOWN


def test_invalid_workspace_config(e):
    with pytest.raises(ValueError): VirtualWorkspace(e.u,object())
    with pytest.raises(ValueError): DevelopmentEngine(object())


def test_read_output_limit(e):
    e.app=_compose(e.u,e.clock,e.ids,e.runner,OfflineValidator(),FakeModel(e.u),ResourceLimits(30,128,100,output_bytes=2),SecurityService(e.u,e.engine))
    a=e.make(ActionKind.READ_FILE,PathPayload(RelativePath('src/main.asm')))
    assert e.run(a).results[0].outcome is Outcome.UNKNOWN


def test_report_output_limit_rolls_back(e):
    e.app=_compose(e.u,e.clock,e.ids,e.runner,OfflineValidator(),FakeModel(e.u),ResourceLimits(30,128,100,output_bytes=16),SecurityService(e.u,e.engine))
    a=e.patch(); assert e.run(a).results[0].outcome is Outcome.UNKNOWN and e.get()[0]==0


def test_no_observation_after_failed_dispatch(e):
    a=e.patch(expected=Digest.of(b'wrong')); e.run(a)
    with e.u.transaction(): intent=e.u.intents.get(a.task_id,a.id)
    assert e.runner.inspect(intent) is None


def test_pin_wrong_type(e):
    with pytest.raises(AccessDenied): e.w.pin(S,None)


def test_stage_wrong_type(e):
    with pytest.raises(AccessDenied): e.w.stage_patch(S,'src/main.asm',b'x')


def test_controlled_correction_requires_fresh_action(e):
    a=e.make(ActionKind.BUILD,ProfilePayload('make',BUILD.digest)); t=e.run(a)
    t=e.app.development.validate(S,t.id); assert t.state is TaskState.VALIDATING
    b=Action(ActionId(e.ids.new()),t.id,P.id,ActionKind.READ_FILE,PathPayload(RelativePath('src/main.asm')))
    t=e.app.tasks.correct(S,t.id,Plan(t.id,P.id,2,(b,)))
    assert t.retries==1 and a.id in t.retired_ids
    e.app.tasks.start(S,t.id)
    with pytest.raises(AccessDenied): e.w.pin(S,a)
    t=e.run(b); assert t.results[0].outcome is Outcome.PASS
    assert e.app.development.validate(S,t.id).state is TaskState.VALIDATING


def test_pending_job_full_binding(e):
    from sofia.integration.job_contract import bind_pending_job, toolchain_manifest, verify_inputs
    a=e.make(ActionKind.BUILD,ProfilePayload(BUILD.profile,BUILD.digest));e.w.pin(S,a)
    assert e.app.development.step(S,a.task_id).state is TaskState.WAITING_APPROVAL
    approval=e.app.approvals.grant(S,a.task_id,a.id)
    tc=toolchain_manifest(BUILD.argv,Digest.of(b'rootfs descriptor'),Digest.of(b'executable descriptor'))
    captured=[]
    original=e.app.development.runner
    class CaptureOnly:
        def start(self,spec):
            job,raw,sandbox=bind_pending_job(e.w,spec,str(UUID(int=999)),tc)
            verify_inputs(job,raw,tc,sandbox)
            captured.append((job,spec))
            return ExecutionResult(a.id,Outcome.SKIP,Digest.of(b'admission preparation only'))
    from sofia.domain import ExecutionResult
    e.app.development.runner=CaptureOnly()
    try:
        t=e.app.development.step(S,a.task_id,approval.id)
        assert t.results[0].outcome is Outcome.SKIP and len(captured)==1
        j,spec=captured[0];o=j.data
        assert o['action_digest']==a.digest.value and o['approval']==str(approval.id)
        assert o['snapshot']==e.base.value and o['revision']==0 and o['authorization']==spec.evidence.value
        with e.u.transaction():
            assert e.u.approvals.get(approval.id).consumed_at is not None
            assert e.u._run('SELECT token FROM project_fences WHERE project=?',(str(P.id),)).fetchone()==(o['fence'],)
        # Committed intent is gone and guard not held; no replay preparation.
        with pytest.raises(Exception):bind_pending_job(e.w,spec,str(UUID(int=999)),tc)
    finally:e.app.development.runner=original
