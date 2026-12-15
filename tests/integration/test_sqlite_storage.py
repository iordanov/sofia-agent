"""Real SQLite, local kernel locks, restart and synthetic provider; no live I/O to APIs/workers."""
from dataclasses import replace
from datetime import datetime, timezone, timedelta
from pathlib import Path
import os
import sqlite3
import subprocess
import sys
from uuid import UUID
import pytest
from sofia.domain import *
from sofia.domain.errors import RevisionConflict, AccessDenied, InvalidTransition, BudgetExceeded
from sofia.application.dto import AuditEvent, Scope
from sofia.application.errors import PersistenceError, NotFound, LeaseConflict, ModelError
from sofia.application.security import PolicyEngine, ProjectRules, Membership, Role, ProfileRule, PathRule, SecurityEvent, SecurityEventKind, Operation
from sofia.application.services.security import SecurityService
from sofia.adapters.outbound.fakes import FixedClock, SequentialIds, FakeRunner, FakeValidator, FakeModel
from sofia.adapters.outbound.storage import SQLiteUnitOfWork
from sofia.adapters.outbound.storage.codec import encode, decode
from sofia.adapters.outbound.storage.schema import APP_ID, MIGRATIONS, checksum
from sofia.adapters.outbound.model import ModelProfile, Template, Pricing, ControlledModelProvider, BackendReply
from sofia.bootstrap import _compose

D=Digest.of(b'evidence'); NOW=datetime(2026,12,13,tzinfo=timezone.utc)
def uid(cls,n): return cls(UUID(int=n))
P=Project(uid(ProjectId,1),'registered',PolicyVersion(1)); P2=Project(uid(ProjectId,9),'other',PolicyVersion(1)); A=uid(ActorId,2)
S=Scope(A,P.id); POL=Policy(P.id,P.policy_version,A,frozenset(ActionKind),frozenset({ActionKind.BUILD}))

def private(path): path.mkdir(mode=0o700); return path
@pytest.fixture
def db(tmp_path):
    u=SQLiteUnitOfWork(private(tmp_path/'state')); u.register(P,(POL,)); return u

def new_task(u, n=100):
    t=Task(uid(TaskId,n),P.id,'development goal')
    with u.transaction(): u.tasks.add(t); u.budgets.add(t.id,Budget(100))
    return t

def running(u,n=100):
    t=new_task(u,n); a=Action(uid(ActionId,n+1),t.id,P.id,ActionKind.BUILD,ProfilePayload('build',D)); p=Plan(t.id,P.id,1,(a,))
    with u.transaction():
        for event,kw in ((Event.PLAN,{}),(Event.ACCEPT_PLAN,{'plan':p}),(Event.START,{})):
            updated=t.transition(event,expected_revision=t.revision,**kw); u.tasks.save(updated,t.revision); t=updated
    return t,a

def approval(a): return Approval(uid(ApprovalId,44),A,P.id,a.id,a.digest,P.policy_version,NOW,NOW+timedelta(seconds=30))
def record_intent(u,t,a):
    intent=ExecutionIntent(a.id,a.digest,D)
    with u.transaction():
        u.intents.add(t.id,intent); u.tasks.save(t.record_intent(intent,expected_revision=t.revision),t.revision)
    return intent

@pytest.mark.parametrize('obj',[P,POL,D,Budget(100),ResourceLimits(30,128,100),Scope(A,P.id),Task(uid(TaskId,8),P.id,'goal'),MemoryEntry(P.id,D,KnowledgeClass.FACT,1,D),SecurityEvent(NOW,SecurityEventKind.ADMITTED,A,P.id,Operation.TASK_GET)])
def test_codec_roundtrip(obj): assert decode(encode(obj),type(obj))==obj
@pytest.mark.parametrize('bad',['{}','null','{"version":1,"record":{"type":"os.system","data":"anything"}}','{"version":1,"record":0}','{"version":true,"record":null}','{"version":1,"version":1,"record":null}','[]','x'*4194305])
def test_codec_reject(bad):
    with pytest.raises(PersistenceError): decode(bad,Project)

def test_read_restart(db):
    t=new_task(db); fresh=SQLiteUnitOfWork(db.directory)
    with fresh.transaction():
        assert fresh.projects.get(P.id)==P and fresh.policies.get(P.id,A)==POL
        assert fresh.tasks.get(t.id)==t and fresh.budgets.get(t.id)==Budget(100)
        assert fresh.budgets.history(t.id)==(('initial',None,Budget(100)),)

def test_transaction_required(db):
    with pytest.raises(PersistenceError): db.projects.get(P.id)
    with db.transaction(),pytest.raises(PersistenceError):
        with db.transaction(): pass

def test_rollback_all(db):
    with pytest.raises(RuntimeError):
        with db.transaction():
            t=Task(uid(TaskId,100),P.id,'goal'); db.tasks.add(t); db.budgets.add(t.id,Budget(100)); db.audit.append(AuditEvent(S,t.id,0,'created',NOW)); raise RuntimeError()
    with db.transaction():
        with pytest.raises(NotFound): db.tasks.get(uid(TaskId,100))
        assert not db.audit.all()

def test_revision_and_project_binding(db):
    t=new_task(db)
    with db.transaction():
        with pytest.raises(RevisionConflict): db.tasks.save(replace(t,revision=1),99)
        with pytest.raises(RevisionConflict): db.tasks.save(replace(t,revision=1,project_id=P2.id),0)
        with pytest.raises(RevisionConflict): db.tasks.add(t)
        assert db.tasks.get(t.id)==t

def test_foreign_key_and_register_atomic(db):
    with pytest.raises(RevisionConflict): db.register(P2,(POL,))
    with db.transaction():
        with pytest.raises(NotFound): db.projects.get(P2.id)
        with pytest.raises(RevisionConflict): db.tasks.add(Task(uid(TaskId,10),P2.id,'goal'))

def test_secret_goal(db):
    with db.transaction(),pytest.raises(AccessDenied): db.tasks.add(Task(uid(TaskId,11),P.id,'password=synthetic-secret'))

def test_approval_replay_and_binding(db):
    t,a=running(db); grant=approval(a); consumed=grant.consume(A,P,a,NOW)
    with db.transaction(): db.approvals.add(grant); db.approvals.replace(grant,consumed)
    fresh=SQLiteUnitOfWork(db.directory)
    with fresh.transaction():
        assert fresh.approvals.get(grant.id)==consumed
        for before,after in [(grant,consumed),(consumed,grant),(consumed,replace(consumed,action_digest=Digest.of(b'other')))]:
            with pytest.raises(RevisionConflict): fresh.approvals.replace(before,after)
        revoked=consumed.revoke(); fresh.approvals.replace(consumed,revoked)
        with pytest.raises(RevisionConflict): fresh.approvals.replace(revoked,consumed)

def test_approval_consumption_rollback(db):
    t,a=running(db); grant=approval(a)
    with db.transaction(): db.approvals.add(grant)
    with pytest.raises(RuntimeError):
        with db.transaction(): db.approvals.replace(grant,grant.consume(A,P,a,NOW)); raise RuntimeError()
    with db.transaction(): assert db.approvals.get(grant.id)==grant

def test_intent_observation_restart(db):
    t,a=running(db); intent=record_intent(db,t,a); result=ExecutionResult(a.id,Outcome.PASS,D,0,(Artifact(RelativePath('build/out'),D,1),))
    with db.project_guard(P.id),db.transaction(): db.intents.claim_dispatch(t.id,intent); db.intents.record_observed(t.id,intent,result)
    fresh=SQLiteUnitOfWork(db.directory)
    with fresh.project_guard(P.id),fresh.transaction():
        assert fresh.intents.observed(intent)==result
        assert fresh.intents.observed(replace(intent,authorization_evidence=Digest.of(b'wrong'))) is None
        with pytest.raises(RevisionConflict): fresh.intents.claim_dispatch(t.id,intent)
        with pytest.raises(RevisionConflict): fresh.intents.record_observed(t.id,intent,result)

def test_intent_requires_guard(db):
    t,a=running(db); intent=record_intent(db,t,a)
    with db.transaction(),pytest.raises(LeaseConflict): db.intents.claim_dispatch(t.id,intent)

def test_wrong_observation(db):
    t,a=running(db); intent=record_intent(db,t,a)
    with db.project_guard(P.id),db.transaction():
        db.intents.claim_dispatch(t.id,intent)
        with pytest.raises(RevisionConflict): db.intents.record_observed(t.id,intent,ExecutionResult(a.id,Outcome.UNKNOWN))
        with pytest.raises(RevisionConflict): db.intents.record_observed(t.id,intent,ExecutionResult(uid(ActionId,999),Outcome.PASS,D))
        assert db.intents.observed(intent) is None

def reserve(db,t,req,amount=20):
    with db.transaction():
        db.model_requests.claim(req,t.id,amount); b=db.budgets.get(t.id); db.budgets.save(t.id,b,b.reserve(amount))

def test_budget_ledger_and_replay(db):
    t=new_task(db); r=uid(ActionId,500); reserve(db,t,r)
    with db.project_guard(P.id),db.transaction():
        db.model_requests.assert_binding(r,t.id,20); db.model_requests.claim_dispatch(r)
    fresh=SQLiteUnitOfWork(db.directory)
    with fresh.project_guard(P.id),fresh.transaction():
        assert not fresh.model_requests.get(r)
        with pytest.raises(RevisionConflict): fresh.model_requests.claim_dispatch(r)
        b=fresh.budgets.get(t.id); fresh.budgets.save(t.id,b,b.settle(20,25))
        assert fresh.budgets.get(t.id)==Budget(100,25)
        assert [x[0] for x in fresh.budgets.history(t.id)]==['initial','reserve','settle']
        with pytest.raises(RevisionConflict): fresh.budgets.save(t.id,b,b.settle(20,25))
        with pytest.raises(RevisionConflict): fresh.model_requests.claim(r,t.id,20)

def test_budget_binding_guard_and_rollback(db):
    t=new_task(db); r=uid(ActionId,500); reserve(db,t,r)
    with db.transaction():
        with pytest.raises(LeaseConflict): db.model_requests.claim_dispatch(r)
        with pytest.raises(RevisionConflict): db.model_requests.assert_binding(r,t.id,19)
        with pytest.raises(RevisionConflict): db.model_requests.claim(uid(ActionId,501),t.id,1)
    with pytest.raises(RuntimeError):
        with db.project_guard(P.id),db.transaction(): db.model_requests.claim_dispatch(r); raise RuntimeError()
    with db.transaction(): assert db.model_requests.get(r)

def test_restart_recovery(db):
    t,a=running(db); intent=record_intent(db,t,a); other=new_task(db,300); r=uid(ActionId,500); reserve(db,other,r)
    fresh=SQLiteUnitOfWork(db.directory); assert fresh.recover_project(P.id)==(t.id,)
    with fresh.transaction():
        assert fresh.tasks.get(t.id).intent==intent and fresh.tasks.unresolved(P.id,other.id)
        assert fresh.budgets.get(other.id)==Budget(100,0,20,True)
        assert not fresh.model_requests.get(r)
        with pytest.raises(BudgetExceeded): fresh.budgets.get(other.id).reserve(1)
    assert fresh.recover_project(P.id)==(t.id,)
    with fresh.transaction(): assert len(fresh.budgets.history(other.id))==3

def test_memory_and_audit(db):
    t=new_task(db); e=MemoryEntry(P.id,D,KnowledgeClass.HYPOTHESIS,1,D)
    with db.transaction():
        db.memory.append(e); db.audit.append(AuditEvent(S,t.id,0,'memory_appended',NOW,evidence=D))
        with pytest.raises(RevisionConflict): db.memory.append(e)
        with pytest.raises(RevisionConflict): db.memory.append(replace(e,revision=3))
        with pytest.raises(RevisionConflict): db.audit.append(AuditEvent(S,t.id,1,'created',NOW))
    sec=SecurityEvent(NOW,SecurityEventKind.ADMITTED,A,P.id,Operation.MEMORY_APPEND); db.security_audit.append(sec)
    fresh=SQLiteUnitOfWork(db.directory)
    with fresh.transaction():
        assert fresh.memory.query(P.id)==(e,) and fresh.memory.query(P2.id)==()
        assert fresh.security_audit.all()==(sec,) and fresh.audit.all()[0].evidence==D

def test_lock_fence_cross_process(db):
    env=dict(os.environ,PYTHONPATH=str(Path('src').resolve()))
    child='''from sofia.adapters.outbound.storage import SQLiteUnitOfWork
from sofia.domain import ProjectId
from sofia.application.errors import LeaseConflict
from uuid import UUID
import sys
u=SQLiteUnitOfWork(sys.argv[1])
try:
    with u.project_guard(ProjectId(UUID(int=1))): pass
except LeaseConflict: sys.exit(7)
'''
    with db.project_guard(P.id) as first:
        assert subprocess.run([sys.executable,'-c',child,str(db.directory)],env=env,timeout=8).returncode==7
    with SQLiteUnitOfWork(db.directory).project_guard(P.id) as second: assert second==first+1

def test_crash_releases_lock_not_intent(db):
    t,a=running(db); intent=record_intent(db,t,a)
    code='''from sofia.adapters.outbound.storage import SQLiteUnitOfWork
from sofia.domain import ProjectId
from uuid import UUID
import os,sys
u=SQLiteUnitOfWork(sys.argv[1]); p=ProjectId(UUID(int=1))
with u.project_guard(p): os._exit(19)
'''
    assert subprocess.run([sys.executable,'-c',code,str(db.directory)],env=dict(os.environ,PYTHONPATH=str(Path('src').resolve())),timeout=8).returncode==19
    assert SQLiteUnitOfWork(db.directory).recover_project(P.id)==(t.id,)

def test_backup_restore_quarantine(db,tmp_path):
    t=new_task(db); b=private(tmp_path/'backup'); restored=private(tmp_path/'restore')
    db.backup(b); r=SQLiteUnitOfWork.restore_for_inspection(b,restored)
    assert r.quarantined
    with r.transaction(): assert r.tasks.get(t.id)==t
    with pytest.raises(PersistenceError):
        with r.project_guard(P.id): pass
    with pytest.raises(PersistenceError):
        with r.transaction(): r.tasks.add(Task(uid(TaskId,101),P.id,'other'))
    with pytest.raises(PersistenceError): db.backup(b)
    with pytest.raises(PersistenceError): SQLiteUnitOfWork.restore_for_inspection(db.directory,private(tmp_path/'bad'))

@pytest.mark.parametrize('mode',[0o755,0o770,0o777])
def test_directory_modes(tmp_path,mode):
    p=private(tmp_path/'state'); p.chmod(mode)
    with pytest.raises(PersistenceError): SQLiteUnitOfWork(p)

@pytest.mark.parametrize('kind',['symlink','hardlink','fifo','mode'])
def test_unsafe_database_file(tmp_path,kind):
    p=private(tmp_path/'state'); target=tmp_path/'target'; target.touch(mode=0o600); f=p/'state.sqlite3'
    if kind=='symlink': f.symlink_to(target)
    elif kind=='hardlink': os.link(target,f)
    elif kind=='fifo': os.mkfifo(f,0o600)
    else:
        f.touch(mode=0o600)
        f.chmod(0o644)  # Deliberately unsafe even with umask 077.
    with pytest.raises(PersistenceError): SQLiteUnitOfWork(p)

@pytest.mark.parametrize('statement',["PRAGMA user_version=999","PRAGMA application_id=123","UPDATE schema_migrations SET checksum='bad' WHERE version=1"])
def test_migration_reject(db,statement):
    with sqlite3.connect(db.path) as c: c.execute(statement)
    with pytest.raises(PersistenceError): SQLiteUnitOfWork(db.directory)

def test_migrate_v1(tmp_path):
    p=private(tmp_path/'state'); f=p/'state.sqlite3'; f.touch(mode=0o600)
    with sqlite3.connect(f) as c:
        c.execute('CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, checksum TEXT NOT NULL)')
        for sql in MIGRATIONS[0]: c.execute(sql)
        c.execute('INSERT INTO schema_migrations VALUES(1,?)',(checksum(MIGRATIONS[0]),)); c.execute(f'PRAGMA application_id={APP_ID}'); c.execute('PRAGMA user_version=1')
        t=Task(uid(TaskId,4),P.id,'goal'); c.execute('INSERT INTO projects VALUES(?,?)',(str(P.id),encode(P))); c.execute('INSERT INTO tasks VALUES(?,?,?,?,?)',(str(t.id),str(P.id),0,0,encode(t))); c.execute('INSERT INTO budgets VALUES(?,?)',(str(t.id),encode(Budget(100))))
    u=SQLiteUnitOfWork(p)
    with u.transaction(): assert u.tasks.get(t.id)==t and u.budgets.history(t.id)==(('initial',None,Budget(100)),)

def test_tampered_snapshot_binding(db):
    t=new_task(db)
    with sqlite3.connect(db.path) as c: c.execute('UPDATE tasks SET revision=7 WHERE id=?',(str(t.id),))
    with db.transaction(),pytest.raises(PersistenceError): db.tasks.get(t.id)

def test_application_flow_sqlite(db):
    clock=FixedClock(NOW); ids=SequentialIds(); runner=FakeRunner(db); validator=FakeValidator(); model=FakeModel(db)
    rule=ProfileRule.command(ActionKind.BUILD,'build',('/usr/bin/make',)); engine=PolicyEngine((ProjectRules(P.id,P.policy_version,(Membership(A,frozenset({Role.OPERATOR,Role.APPROVER})),),profiles=(rule,),commands=frozenset({rule.argv})),))
    security=SecurityService(db,engine); runner.security=security; runner.security_clock=clock
    uc=_compose(db,clock,ids,runner,validator,model,ResourceLimits(30,128,100),security)
    t=uc.tasks.begin_plan(S,uc.tasks.create(S,'goal',100).id); a=Action(uid(ActionId,101),t.id,P.id,ActionKind.BUILD,ProfilePayload('build',rule.digest)); t=uc.tasks.start(S,uc.tasks.accept_plan(S,t.id,Plan(t.id,P.id,1,(a,))).id)
    assert uc.development.step(S,t.id).state is TaskState.WAITING_APPROVAL
    grant=uc.approvals.grant(S,t.id,a.id); runner.results[a.id]=ExecutionResult(a.id,Outcome.PASS,D)
    assert uc.development.step(S,t.id,grant.id).all_passed
    validator.evidence=D; assert uc.development.validate(S,t.id).state is TaskState.COMPLETED
    fresh=SQLiteUnitOfWork(db.directory)
    with fresh.transaction(): assert fresh.tasks.get(t.id).state is TaskState.COMPLETED and fresh.approvals.get(grant.id).consumed_at==NOW

class Backend:
    def propose(self,profile,context,timeout): return BackendReply(b'{"actions":[{"template":0,"depends_on":[]}]}',1,1)

def test_provider_flow_sqlite(db):
    context=b'goal'; rule=ProfileRule(ActionKind.MODEL_CONTEXT,'context',Digest.of(context)); engine=PolicyEngine((ProjectRules(P.id,P.policy_version,(Membership(A,frozenset({Role.OPERATOR,Role.APPROVER})),),paths=(PathRule(RelativePath('src'),frozenset({ActionKind.READ_FILE})),),profiles=(rule,)),))
    clock=FixedClock(NOW); ids=SequentialIds(); security=SecurityService(db,engine)
    profile=ModelProfile(P.id,P.policy_version,'context',(Template(ActionKind.READ_FILE,PathPayload(RelativePath('src/main.py'))),),Pricing(1000000,1000000,10,10),'test-model')
    provider=ControlledModelProvider(db,clock,ids,security,(profile,),Backend()); uc=_compose(db,clock,ids,FakeRunner(db),FakeValidator(),provider,ResourceLimits(30,128,100),security)
    t=uc.tasks.begin_plan(S,uc.tasks.create(S,'goal',100).id); req=Action(uid(ActionId,900),t.id,P.id,ActionKind.MODEL_CONTEXT,ProfilePayload('context',Digest.of(context))); grant=uc.approvals.grant_model(S,t.id,req)
    plan=uc.planning.propose(S,t.id,req,context,20,grant.id)
    assert len(plan.actions)==1
    fresh=SQLiteUnitOfWork(db.directory)
    with fresh.transaction():
        assert fresh.budgets.get(t.id)==Budget(100,2)
        assert not fresh.model_requests.get(req.id)
        assert [e.kind for e in fresh.audit.all()][-1]=='model_settled'

def test_memory_content_bound(db):
    raw=b'project documentation'; entry=MemoryEntry(P.id,D,KnowledgeClass.FACT,1,Digest.of(raw))
    with db.transaction():
        db.memory.append(entry)
        with pytest.raises(RevisionConflict): db.memory.put_content(entry,b'wrong content')
        with pytest.raises(AccessDenied): db.memory.put_content(entry,b'password=synthetic-secret')
        db.memory.put_content(entry,raw)
        with pytest.raises(RevisionConflict): db.memory.put_content(entry,raw)
    fresh=SQLiteUnitOfWork(db.directory)
    with fresh.transaction():
        assert fresh.memory.get_content(entry)==raw
        with pytest.raises(NotFound): fresh.memory.get_content(replace(entry,project_id=P2.id))
    with sqlite3.connect(db.path) as c: c.execute('UPDATE memory_content SET content=?',(b'tampered',))
    with fresh.transaction(),pytest.raises(PersistenceError): fresh.memory.get_content(entry)

def test_crash_rolls_back_sql_transaction(db):
    code='''from sofia.adapters.outbound.storage import SQLiteUnitOfWork
from sofia.domain import ProjectId, Task, TaskId, Budget
from uuid import UUID
import os,sys
u=SQLiteUnitOfWork(sys.argv[1]); p=ProjectId(UUID(int=1))
with u.project_guard(p),u.transaction():
    t=Task(TaskId(UUID(int=4321)),p,'goal'); u.tasks.add(t); u.budgets.add(t.id,Budget(9)); os._exit(17)
'''
    assert subprocess.run([sys.executable,'-c',code,str(db.directory)],env=dict(os.environ,PYTHONPATH=str(Path('src').resolve())),timeout=8).returncode==17
    fresh=SQLiteUnitOfWork(db.directory)
    with fresh.transaction():
        with pytest.raises(NotFound): fresh.tasks.get(uid(TaskId,4321))

def test_migration_rollback_on_collision(tmp_path):
    p=private(tmp_path/'state'); f=p/'state.sqlite3'; f.touch(mode=0o600)
    with sqlite3.connect(f) as c:
        c.execute('CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, checksum TEXT NOT NULL)')
        for sql in MIGRATIONS[0]: c.execute(sql)
        c.execute('INSERT INTO schema_migrations VALUES(1,?)',(checksum(MIGRATIONS[0]),)); c.execute(f'PRAGMA application_id={APP_ID}'); c.execute('PRAGMA user_version=1'); c.execute('CREATE TABLE project_fences(bad TEXT)')
    with pytest.raises(PersistenceError): SQLiteUnitOfWork(p)
    with sqlite3.connect(f) as c:
        assert c.execute('PRAGMA user_version').fetchone()==(1,)
        assert c.execute("SELECT 1 FROM sqlite_schema WHERE name='budget_ledger'").fetchone() is None

def test_recovery_service_uses_persisted_evidence(db):
    from sofia.application.services.recovery import RecoveryService
    t,a=running(db); intent=record_intent(db,t,a); result=ExecutionResult(a.id,Outcome.PASS,D)
    with db.project_guard(P.id),db.transaction(): db.intents.claim_dispatch(t.id,intent); db.intents.record_observed(t.id,intent,result)
    fresh=SQLiteUnitOfWork(db.directory)
    class InspectionOnly:
        def inspect(self,intent):
            with fresh.transaction(): return fresh.intents.observed(intent)
        def start(self,spec): raise AssertionError('Recovery must never dispatch')
    rules=ProjectRules(P.id,P.policy_version,(Membership(A,frozenset({Role.OPERATOR,Role.APPROVER})),))
    service=RecoveryService(fresh,FixedClock(NOW),InspectionOnly(),security=SecurityService(fresh,PolicyEngine((rules,))))
    current=service.recover(S,t.id)
    assert current.intent is None and current.results==(result,) and current.state is TaskState.PAUSED

def test_model_unknown_cannot_clear(db):
    t=new_task(db); r=uid(ActionId,500); reserve(db,t,r); db.recover_project(P.id)
    with db.transaction():
        b=db.budgets.get(t.id)
        with pytest.raises(RevisionConflict): db.budgets.save(t.id,b,Budget(100))
        with pytest.raises(RevisionConflict): db.model_requests.claim(uid(ActionId,501),t.id,20)

def test_open_request_id_global(db):
    t=new_task(db); other=new_task(db,300); r=uid(ActionId,500); reserve(db,t,r)
    with db.transaction(),pytest.raises(RevisionConflict): db.model_requests.claim(r,other.id,20)

def test_backup_keeps_consumed_approval(db,tmp_path):
    t,a=running(db); grant=approval(a); consumed=grant.consume(A,P,a,NOW)
    with db.transaction(): db.approvals.add(grant); db.approvals.replace(grant,consumed)
    b=private(tmp_path/'copy'); db.backup(b); r=SQLiteUnitOfWork(b)
    with r.transaction(): assert r.approvals.get(grant.id)==consumed
    with pytest.raises(PersistenceError):
        with r.transaction(): r.approvals.replace(consumed,consumed.revoke())

def test_linux_read_adapter_durable_evidence(db,tmp_path):
    from sofia.adapters.outbound.linux import BoundaryAuthorizer, LinuxExecutionAdapter, WorkspaceBinding
    from sofia.infrastructure.linux.filesystem import ReadOnlyRoot
    from sofia.application.errors import SandboxUnavailable
    from sofia.application.dto import AuthorizedAction
    raw=b'fixture'; root=tmp_path/'project'; root.mkdir(); (root/'src').mkdir(); (root/'src'/'main.py').write_bytes(raw)
    t=new_task(db); a=Action(uid(ActionId,101),t.id,P.id,ActionKind.READ_FILE,PathPayload(RelativePath('src/main.py'),Digest.of(raw)))
    p=Plan(t.id,P.id,1,(a,)); limits=ResourceLimits(30,128,100)
    proof=Digest.canonical({'actor':str(A),'project':str(P.id),'action':a.digest.value,'policy':1,'approval':None,'limits':[limits.timeout_seconds,limits.memory_mib,limits.cpu_percent,limits.output_bytes,limits.max_processes,limits.disk_bytes]})
    intent=ExecutionIntent(a.id,a.digest,proof)
    with db.transaction():
        for event,kw in ((Event.PLAN,{}),(Event.ACCEPT_PLAN,{'plan':p}),(Event.START,{})):
            updated=t.transition(event,expected_revision=t.revision,**kw); db.tasks.save(updated,t.revision); t=updated
        db.intents.add(t.id,intent); db.tasks.save(t.record_intent(intent,expected_revision=t.revision),t.revision)
    engine=PolicyEngine((ProjectRules(P.id,P.policy_version,(Membership(A,frozenset({Role.OPERATOR})),),paths=(PathRule(RelativePath('src'),frozenset({ActionKind.READ_FILE})),)),))
    spec=AuthorizedAction(S,a,P.policy_version,proof,limits)
    with ReadOnlyRoot(root) as handle:
        adapter=LinuxExecutionAdapter(BoundaryAuthorizer(db,FixedClock(NOW),engine),(WorkspaceBinding(P.id,P.root_id,handle),))
        with db.project_guard(P.id):
            if os.getuid()==0:
                with pytest.raises(SandboxUnavailable): adapter.start(spec)
                result=None
            else:
                result=adapter.start(spec); assert result.evidence==Digest.of(raw)
        fresh=SQLiteUnitOfWork(db.directory)
        adapter2=LinuxExecutionAdapter(BoundaryAuthorizer(fresh,FixedClock(NOW),engine),(WorkspaceBinding(P.id,P.root_id,handle),))
        assert adapter2.inspect(intent)==result
        with fresh.project_guard(P.id),pytest.raises(SandboxUnavailable): adapter2.start(spec)

def test_sqlite_audit_failure_rolls_back_approval_intent(db):
    t,a=running(db); grant=approval(a); intent=ExecutionIntent(a.id,a.digest,D)
    with db.transaction(): db.approvals.add(grant)
    with sqlite3.connect(db.path) as conn:
        conn.execute("CREATE TRIGGER test_fail BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'synthetic'); END")
    with pytest.raises(PersistenceError):
        with db.transaction():
            db.approvals.replace(grant,grant.consume(A,P,a,NOW)); db.intents.add(t.id,intent)
            db.tasks.save(t.record_intent(intent,expected_revision=t.revision),t.revision)
            db.audit.append(AuditEvent(S,t.id,t.revision+1,'intent',NOW,a.id,D))
    with db.transaction():
        assert db.approvals.get(grant.id)==grant and db.tasks.get(t.id)==t
        with pytest.raises(NotFound): db.intents.get(t.id,a.id)

def test_database_replaced_with_symlink_after_open(db,tmp_path):
    moved=db.path.with_name('old'); db.path.rename(moved); db.path.symlink_to(moved)
    with pytest.raises(PersistenceError):
        with db.transaction(): pass

def test_backup_marker_prevents_mutation_even_if_db_flag_missing(db,tmp_path):
    b=private(tmp_path/'backup'); db.backup(b)
    with sqlite3.connect(b/'state.sqlite3') as c: c.execute('DELETE FROM restore_quarantine')
    q=SQLiteUnitOfWork(b); assert q.quarantined
    with pytest.raises(PersistenceError):
        with q.transaction(): q.projects.add(P2)

def test_fence_checked_at_dispatch(db):
    t,a=running(db); intent=record_intent(db,t,a)
    with db.project_guard(P.id) as token,db.transaction():
        assert db.require_project_guard(P.id)==token
        db._run('UPDATE project_fences SET token=token+1 WHERE project=?',(str(P.id),))
        with pytest.raises(LeaseConflict): db.intents.claim_dispatch(t.id,intent)
    with db.project_guard(P.id) as next_token,db.transaction():
        assert next_token==token+2
        db.intents.claim_dispatch(t.id,intent)

def test_guard_wrong_project(db):
    db.register(P2,())
    t,a=running(db); intent=record_intent(db,t,a)
    with db.project_guard(P2.id),db.transaction(),pytest.raises(LeaseConflict): db.intents.claim_dispatch(t.id,intent)

def test_open_foreign_database(tmp_path):
    p=private(tmp_path/'state'); f=p/'state.sqlite3'; f.touch(mode=0o600)
    with sqlite3.connect(f) as c: c.execute('CREATE TABLE unrelated(a INTEGER)')
    with pytest.raises(PersistenceError): SQLiteUnitOfWork(p)
    with sqlite3.connect(f) as c: assert c.execute("SELECT 1 FROM sqlite_schema WHERE name='unrelated'").fetchone()==(1,)

def test_no_stale_budget_ledger_update(db):
    t=new_task(db); r=uid(ActionId,500); reserve(db,t,r)
    with db.transaction(),pytest.raises(RevisionConflict): db.budgets.save(t.id,Budget(100),Budget(100).mark_unknown())
