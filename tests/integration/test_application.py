"""Use-case integration with only in-memory, non-executing adapters."""
from datetime import datetime, timezone, timedelta
from dataclasses import replace
from uuid import UUID
import pytest
from sofia.domain import *
from sofia.domain.errors import (AccessDenied, ApprovalInvalid, InvalidTransition,
    InvalidPlan, BudgetExceeded, RevisionConflict)
from sofia.application import Scope
from sofia.application.dto import ModelReply, StopReport
from sofia.application.errors import LeaseConflict, PersistenceError, ModelError, SandboxUnavailable
from sofia.adapters.outbound.fakes import (MemoryUnitOfWork, FixedClock, SequentialIds,
    FakeRunner, FakeValidator, FakeModel)
from sofia.bootstrap import compose_for_tests

D = Digest.of(b'evidence')

def uid(cls, n): return cls(UUID(int=n))

@pytest.fixture
def env():
    p = Project(uid(ProjectId,1), 'registered', PolicyVersion(1))
    actor = uid(ActorId,2)
    policy = Policy(p.id, p.policy_version, actor,
                    frozenset({ActionKind.BUILD,ActionKind.TEST,ActionKind.DELETE,ActionKind.MODEL_CONTEXT,ActionKind.SYSTEM_STATUS}),
                    frozenset({ActionKind.BUILD}))
    uow = MemoryUnitOfWork([p],[policy])
    clock = FixedClock(datetime(2026,12,13,tzinfo=timezone.utc)); ids = SequentialIds()
    runner = FakeRunner(uow); validator = FakeValidator(); model = FakeModel(uow)
    uc = compose_for_tests(uow,clock,ids,runner,validator,model)
    return uc, uow, clock, runner, validator, model, Scope(actor,p.id)

def action(t, n, kind=ActionKind.BUILD, deps=()):
    payload = PathPayload(RelativePath('file.txt'),D) if kind is ActionKind.DELETE else ProfilePayload('profile',D)
    return Action(uid(ActionId,n),t.id,t.project_id,kind,payload,deps)

def planned(env, kinds=(ActionKind.BUILD, ActionKind.TEST), start=True):
    uc,_,_,_,_,_,scope = env
    task = uc.tasks.create(scope,'goal',100)
    task = uc.tasks.begin_plan(scope,task.id)
    actions = []
    for i, kind in enumerate(kinds, 100):
        actions.append(action(task,i,kind,(actions[-1].id,) if actions else ()))
    task = uc.tasks.accept_plan(scope,task.id,Plan(task.id,scope.project,1,tuple(actions)))
    return (uc.tasks.start(scope,task.id) if start else task), actions

def approved(env,t,a):
    uc,_,_,_,_,_,s=env
    return uc.approvals.grant(s,t.id,a.id)

def test_full_build_test_validation(env):
    uc,uow,_,runner,validator,_,s = env
    t,(b,test) = planned(env)
    assert uc.builds.build(s,t.id).state is TaskState.WAITING_APPROVAL
    a = approved(env,t,b)
    runner.results[b.id] = ExecutionResult(b.id,Outcome.PASS,D,0)
    runner.results[test.id] = ExecutionResult(test.id,Outcome.PASS,D,0)
    assert uc.builds.build(s,t.id,a.id).state is TaskState.RUNNING
    assert uc.tests.run(s,t.id).all_passed
    assert uc.development.validate(s,t.id).state is TaskState.VALIDATING
    validator.evidence = D
    assert uc.development.validate(s,t.id).state is TaskState.COMPLETED
    with uow.transaction(): assert uow.approvals.get(a.id).consumed_at is not None
    kinds = [e.kind for e in uow.events()]
    assert kinds.index('intent') < kinds.index('result') < kinds.index('completed')
    assert len(runner.calls)==2

@pytest.mark.parametrize('bad_scope',[Scope(uid(ActorId,999),uid(ProjectId,1)),Scope(uid(ActorId,2),uid(ProjectId,999))])
def test_scope_denied(env,bad_scope):
    uc,_,_,_,_,_,s=env
    t=uc.tasks.create(s,'goal')
    with pytest.raises(AccessDenied): uc.tasks.get(bad_scope,t.id)
    with pytest.raises(AccessDenied): uc.tasks.create(bad_scope,'goal')

@pytest.mark.parametrize('mode',['expired','revoked','wrong_action','unknown_id'])
def test_approval_failure(env,mode):
    uc,uow,clock,runner,_,_,s=env
    t,acts=planned(env,(ActionKind.BUILD,ActionKind.BUILD))
    a=approved(env,t,acts[1] if mode=='wrong_action' else acts[0])
    uc.development.step(s,t.id)
    if mode=='expired': clock.value += timedelta(seconds=300)
    if mode=='revoked': uc.approvals.revoke(s,t.id,a.id)
    aid=uid(ApprovalId,999) if mode=='unknown_id' else a.id
    with pytest.raises(ApprovalInvalid): uc.development.step(s,t.id,aid)
    assert not runner.calls and uc.tasks.get(s,t.id).state is TaskState.WAITING_APPROVAL
    with uow.transaction(): assert uow.approvals.get(a.id).consumed_at is None

def test_deny_and_no_dispatch(env):
    uc,uow,_,runner,_,_,s=env
    t,acts=planned(env,(ActionKind.GIT_PUSH,))
    assert uc.development.step(s,t.id).state is TaskState.PAUSED
    assert not runner.calls
    assert 'denied' in [e.kind for e in uow.events()]

def test_model_action_cannot_use_dispatcher(env):
    uc,_,_,runner,_,_,s=env
    t,acts=planned(env,(ActionKind.MODEL_CONTEXT,))
    assert uc.development.step(s,t.id).state is TaskState.PAUSED
    assert not runner.calls

def test_intent_failure_rolls_back_approval(env):
    uc,uow,_,runner,_,_,s=env
    t,(a,)=planned(env,(ActionKind.BUILD,))
    approval=approved(env,t,a)
    uow.fail_audit_kind='intent'
    with pytest.raises(PersistenceError): uc.development.step(s,t.id,approval.id)
    with uow.transaction():
        assert uow.approvals.get(approval.id).consumed_at is None
        assert uow.tasks.get(t.id)==t
        assert not uow.intents.data
    assert not runner.calls

def test_result_commit_failure_recover_without_replay(env):
    uc,uow,_,runner,_,_,s=env
    t,(a,)=planned(env,(ActionKind.TEST,))
    runner.results[a.id]=ExecutionResult(a.id,Outcome.PASS,D,0)
    uow.fail_audit_kind='result'
    with pytest.raises(PersistenceError): uc.development.step(s,t.id)
    assert uc.tasks.get(s,t.id).intent is not None
    with pytest.raises(InvalidTransition): uc.development.step(s,t.id)
    uow.fail_audit_kind=None
    assert uc.recovery.recover(s,t.id).all_passed
    assert uc.recovery.resume(s,t.id).state is TaskState.RUNNING
    assert len(runner.calls)==1

@pytest.mark.parametrize('bad',[RuntimeError('sensitive raw data'),None,'bad reply'])
def test_unknown_blocks_retry_and_resume(env,bad):
    uc,uow,_,runner,_,_,s=env
    t,(a,)=planned(env,(ActionKind.TEST,))
    runner.results[a.id]=bad
    result=uc.development.step(s,t.id)
    assert result.has_unknown and result.state is TaskState.PAUSED
    with pytest.raises(InvalidTransition): uc.recovery.resume(s,t.id)
    with pytest.raises(InvalidTransition): uc.recovery.replan(s,t.id)
    assert uc.recovery.recover(s,t.id)==result
    runner.observed[a.digest]=ExecutionResult(a.id,Outcome.FAIL,D,1)
    assert not uc.recovery.recover(s,t.id).has_unknown
    assert len(runner.calls)==1
    assert 'sensitive raw data' not in repr(uow.events())

def test_wrong_result_identity_is_unknown(env):
    uc,_,_,runner,_,_,s=env
    t,(a,)=planned(env,(ActionKind.TEST,))
    runner.results[a.id]=ExecutionResult(uid(ActionId,999),Outcome.PASS,D,0)
    assert uc.development.step(s,t.id).has_unknown
    assert uc.recovery.recover(s,t.id).has_unknown

def test_no_parallel_project_operation(env):
    uc,uow,_,runner,_,_,s=env
    t,(a,)=planned(env,(ActionKind.TEST,))
    with uow.project_guard(s.project):
        with pytest.raises(LeaseConflict): uc.development.step(s,t.id)
    assert not runner.calls

def test_cancel_requires_stop_and_resolved_outcome(env):
    uc,_,_,runner,_,_,s=env
    t,(a,)=planned(env,(ActionKind.TEST,))
    uc.development.step(s,t.id) # unscripted -> unknown
    assert uc.recovery.cancel(s,t.id).state is TaskState.CANCELLING
    runner.stop_report=StopReport(True,D)
    assert uc.recovery.cancel(s,t.id).state is TaskState.CANCELLING
    runner.stop_report=StopReport(True,D,ExecutionResult(a.id,Outcome.CANCELLED,D))
    assert uc.recovery.cancel(s,t.id).state is TaskState.CANCELLED
    with pytest.raises(InvalidTransition): uc.development.step(s,t.id)

def test_cancel_without_execution(env):
    uc,_,_,runner,_,_,s=env
    t=uc.tasks.create(s,'goal')
    runner.stop_report=StopReport(True,D)
    assert uc.recovery.cancel(s,t.id).state is TaskState.CANCELLED

def test_failure_validation_correction(env):
    uc,_,_,runner,validator,_,s=env
    t,(a,)=planned(env,(ActionKind.TEST,))
    runner.results[a.id]=ExecutionResult(a.id,Outcome.FAIL,D,1)
    uc.tests.run(s,t.id)
    assert uc.development.validate(s,t.id).state is TaskState.VALIDATING
    assert not validator.calls
    b=action(t,999,ActionKind.TEST)
    corrected=uc.tasks.correct(s,t.id,Plan(t.id,t.project_id,2,(b,)))
    assert corrected.retries==1 and a.id in corrected.retired_ids
    assert uc.tasks.start(s,t.id).state is TaskState.RUNNING

def test_build_and_test_share_dispatcher(env):
    uc,_,_,runner,_,_,s=env
    t,(a,)=planned(env,(ActionKind.BUILD,))
    with pytest.raises(InvalidTransition): uc.tests.run(s,t.id)
    assert not runner.calls

def test_create_rollback_and_revision_conflict(env):
    uc,uow,_,_,_,_,s=env
    uow.fail_audit_kind='created'
    with pytest.raises(PersistenceError): uc.tasks.create(s,'goal')
    with uow.transaction(): assert not uow.tasks.data and not uow.budgets.data
    uow.fail_audit_kind=None
    t=uc.tasks.create(s,'goal')
    changed=uc.tasks.begin_plan(s,t.id)
    with uow.transaction(), pytest.raises(RevisionConflict): uow.tasks.save(changed,t.revision)

def model_request(env):
    uc,_,_,_,_,model,s=env
    t=uc.tasks.begin_plan(s,uc.tasks.create(s,'goal',100).id)
    ctx=b'approved context'
    req=Action(uid(ActionId,333),t.id,t.project_id,ActionKind.MODEL_CONTEXT,ProfilePayload('model',Digest.of(ctx)))
    plan=Plan(t.id,t.project_id,1,(action(t,444,ActionKind.TEST),))
    model.reply=ModelReply(plan,7)
    approval=uc.approvals.grant_model(s,t.id,req)
    return t,req,ctx,approval,plan

def test_model_proposal_explicit_approval_budget_and_no_autoaccept(env):
    uc,uow,_,runner,_,model,s=env
    t,req,ctx,a,plan=model_request(env)
    assert uc.planning.propose(s,t.id,req,ctx,10,a.id)==plan
    assert uc.tasks.get(s,t.id).state is TaskState.PLANNING
    assert not runner.calls
    with uow.transaction(): assert uow.budgets.get(t.id)==Budget(100,7)
    with pytest.raises(ApprovalInvalid): uc.planning.propose(s,t.id,req,ctx,10,a.id)
    new_a=uc.approvals.grant_model(s,t.id,req)
    with pytest.raises(RevisionConflict): uc.planning.propose(s,t.id,req,ctx,10,new_a.id)
    assert len(model.calls)==1
    assert uc.tasks.accept_plan(s,t.id,plan).state is TaskState.READY

@pytest.mark.parametrize('mode',['changed','budget','revoked'])
def test_model_denied_before_egress(env,mode):
    uc,uow,_,_,_,model,s=env
    t,req,ctx,a,plan=model_request(env)
    if mode=='revoked': uc.approvals.revoke(s,t.id,a.id,model_request=req)
    with pytest.raises(BudgetExceeded if mode=='budget' else ApprovalInvalid):
        uc.planning.propose(s,t.id,req,ctx+b'changed' if mode=='changed' else ctx,101 if mode=='budget' else 10,a.id)
    assert not model.calls
    with uow.transaction(): assert uow.budgets.get(t.id)==Budget(100)

def test_model_unknown_blocks_subsequent_requests(env):
    uc,uow,_,_,_,model,s=env
    t,req,ctx,a,plan=model_request(env)
    model.reply=RuntimeError('raw provider message')
    with pytest.raises(ModelError,match='unknown'): uc.planning.propose(s,t.id,req,ctx,10,a.id)
    with uow.transaction(): assert uow.budgets.get(t.id).uncertain
    req2=replace(req,id=uid(ActionId,334))
    a2=uc.approvals.grant_model(s,t.id,req2)
    with pytest.raises(BudgetExceeded): uc.planning.propose(s,t.id,req2,ctx,10,a2.id)
    assert len(model.calls)==1

def test_model_invalid_scope_billed(env):
    uc,uow,_,_,_,model,s=env
    t,req,ctx,a,plan=model_request(env)
    model.reply=ModelReply(replace(plan,revision=2),7)
    with pytest.raises(InvalidPlan): uc.planning.propose(s,t.id,req,ctx,10,a.id)
    with uow.transaction(): assert uow.budgets.get(t.id).spent==7

def test_model_overage_recorded(env):
    uc,uow,_,_,_,model,s=env
    t,req,ctx,a,plan=model_request(env)
    model.reply=ModelReply(plan,15)
    with pytest.raises(BudgetExceeded): uc.planning.propose(s,t.id,req,ctx,10,a.id)
    with uow.transaction(): assert uow.budgets.get(t.id).spent==15

def test_memory_metadata_scope_and_revision(env):
    uc,uow,_,_,_,_,s=env
    t=uc.tasks.create(s,'goal')
    entry=MemoryEntry(s.project,D,KnowledgeClass.FACT,1,D)
    assert uc.projects.get(s).id==s.project
    uc.memory.append(s,t.id,entry)
    assert uc.memory.query(s)==(entry,)
    with pytest.raises(RevisionConflict): uc.memory.append(s,t.id,entry)
    with pytest.raises(AccessDenied): uc.memory.append(s,t.id,replace(entry,project_id=uid(ProjectId,99)))

def test_other_task_cannot_dispatch_while_project_unknown(env):
    uc,_,_,runner,_,_,s=env
    first,(a,)=planned(env,(ActionKind.TEST,))
    uc.development.step(s,first.id)
    second,(b,)=planned(env,(ActionKind.TEST,))
    with pytest.raises(InvalidTransition,match='Other project'): uc.development.step(s,second.id)
    runner.observed[a.digest]=ExecutionResult(a.id,Outcome.FAIL,D,1)
    uc.recovery.recover(s,first.id)
    runner.results[b.id]=ExecutionResult(b.id,Outcome.PASS,D)
    assert uc.development.step(s,second.id).all_passed

def test_unobserved_failure_is_unknown(env):
    uc,_,_,runner,_,_,s=env
    t,(a,)=planned(env,(ActionKind.TEST,))
    runner.results[a.id]=ExecutionResult(a.id,Outcome.ERROR)
    assert uc.development.step(s,t.id).has_unknown

def test_plan_action_bound(env):
    uc,_,_,_,_,_,s=env
    t=uc.tasks.begin_plan(s,uc.tasks.create(s,'goal').id)
    p=Plan(t.id,t.project_id,1,tuple(action(t,n,ActionKind.TEST) for n in range(500,757)))
    with pytest.raises(InvalidPlan): uc.tasks.accept_plan(s,t.id,p)

def test_policy_version_change_invalidates_approval(env):
    uc,uow,_,runner,_,_,s=env
    t,(a,)=planned(env,(ActionKind.BUILD,))
    approval=approved(env,t,a)
    with uow.project_guard(s.project),uow.transaction():
        uow.projects.data[s.project]=replace(uow.projects.get(s.project),policy_version=PolicyVersion(2))
        pol=uow.policies.get(s.project,s.actor)
        uow.policies.data[(s.project,s.actor)]=replace(pol,version=PolicyVersion(2))
    with pytest.raises(ApprovalInvalid): uc.development.step(s,t.id,approval.id)
    assert not runner.calls

def test_validation_failure_not_success(env):
    uc,_,_,runner,validator,_,s=env
    t,(a,)=planned(env,(ActionKind.TEST,))
    runner.results[a.id]=ExecutionResult(a.id,Outcome.PASS,D)
    uc.development.step(s,t.id)
    validator.evidence=RuntimeError('test failure')
    assert uc.development.validate(s,t.id).state is TaskState.VALIDATING


def test_cancel_stop_exception_is_not_success(env):
    uc,_,_,runner,_,_,s=env
    t=uc.tasks.create(s,'goal')
    def fail(_): raise RuntimeError('stop failed')
    runner.stop=fail
    assert uc.recovery.cancel(s,t.id).state is TaskState.CANCELLING

def test_concurrent_dispatch_and_cancel_do_not_bypass_lease(env):
    from threading import Event as ThreadEvent, Thread
    uc,_,_,runner,_,_,s=env
    t,(a,)=planned(env,(ActionKind.TEST,))
    started=ThreadEvent(); finish=ThreadEvent(); observed=[]
    def blocking(spec):
        started.set()
        if not finish.wait(3): raise RuntimeError('test timeout')
        return ExecutionResult(a.id,Outcome.PASS,D)
    runner.results[a.id]=blocking
    def dispatch():
        try: observed.append(uc.development.step(s,t.id))
        except Exception as exc: observed.append(exc)
    thread=Thread(target=dispatch)
    thread.start()
    try:
        assert started.wait(2)
        with pytest.raises(LeaseConflict): uc.development.step(s,t.id)
        with pytest.raises(LeaseConflict): uc.recovery.cancel(s,t.id)
    finally:
        finish.set(); thread.join(3)
    assert not thread.is_alive() and len(observed)==1 and observed[0].all_passed
    assert len(runner.calls)==1

def test_runner_refuses_fabricated_authorization(env):
    from sofia.application.dto import AuthorizedAction
    uc,_,_,runner,_,_,s=env
    t,(a,)=planned(env,(ActionKind.TEST,))
    with pytest.raises(SandboxUnavailable): runner.start(AuthorizedAction(s,a,PolicyVersion(1),D,ResourceLimits(1,1,1)))
    assert not runner.calls

def test_no_stale_approval_on_second_action(env):
    uc,_,_,runner,_,_,s=env
    t,(a,b)=planned(env,(ActionKind.BUILD,ActionKind.BUILD))
    approval=approved(env,t,a)
    runner.results[a.id]=ExecutionResult(a.id,Outcome.PASS,D)
    uc.development.step(s,t.id,approval.id)
    with pytest.raises(ApprovalInvalid): uc.development.step(s,t.id,approval.id)
    assert len(runner.calls)==1

def test_fail_and_pause_service(env):
    uc,_,_,_,_,_,s=env
    t,(a,)=planned(env,(ActionKind.TEST,))
    assert uc.tasks.pause(s,t.id).state is TaskState.PAUSED
    assert uc.recovery.replan(s,t.id).state is TaskState.PLANNING
    assert uc.tasks.fail(s,t.id,D).state is TaskState.FAILED


def test_no_manual_failure_with_unknown(env):
    uc,_,_,_,_,_,s=env
    t,(a,)=planned(env,(ActionKind.TEST,))
    uc.development.step(s,t.id)
    with pytest.raises(InvalidTransition): uc.tasks.fail(s,t.id,D)

def test_model_settlement_rollback_leaves_reservation_and_blocks_egress(env):
    uc,uow,_,_,_,model,s=env
    t,req,ctx,a,plan=model_request(env)
    uow.fail_audit_kind='model_settled'
    with pytest.raises(PersistenceError): uc.planning.propose(s,t.id,req,ctx,10,a.id)
    with uow.transaction():
        assert uow.budgets.get(t.id)==Budget(100,0,10)
        assert uow.approvals.get(a.id).consumed_at is not None
    uow.fail_audit_kind=None
    req2=replace(req,id=uid(ActionId,334))
    a2=uc.approvals.grant_model(s,t.id,req2)
    with pytest.raises(BudgetExceeded): uc.planning.propose(s,t.id,req2,ctx,10,a2.id)
    assert len(model.calls)==1

def test_stale_policy_record_denies_project_access(env):
    uc,uow,_,_,_,_,s=env
    with uow.transaction():
        uow.projects.data[s.project]=replace(uow.projects.get(s.project),policy_version=PolicyVersion(2))
    with pytest.raises(AccessDenied): uc.projects.get(s)
