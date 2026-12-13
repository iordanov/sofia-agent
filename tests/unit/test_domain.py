from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from uuid import UUID
import ast
from pathlib import Path
import pytest
from sofia.domain import *
from sofia.domain.errors import (InvariantViolation, InvalidPlan, InvalidTransition,
                                 RevisionConflict, ApprovalInvalid, BudgetExceeded)

P = ProjectId(UUID(int=1))
T = TaskId(UUID(int=2))
U = ActorId(UUID(int=3))
V = PolicyVersion(1)
D = Digest.of(b"observed evidence")
NOW = datetime(2026, 12, 13, tzinfo=timezone.utc)
PROJECT = Project(P, "workspace_1", V)


def action(n=10, kind=ActionKind.BUILD, deps=(), project=P, task=T, payload=None):
    if payload is None:
        payload = ProfilePayload("default", D)
    return Action(ActionId(UUID(int=n)), task, project, kind, payload, deps)


def plan(*actions, revision=1):
    return Plan(T, P, revision, tuple(actions))


def step(task, event, **kw):
    return task.transition(event, expected_revision=task.revision, **kw)


def running(*actions, max_retries=3):
    t = step(Task(T, P, "build and validate", max_retries=max_retries), Event.PLAN)
    t = step(t, Event.ACCEPT_PLAN, plan=plan(*actions))
    return step(t, Event.START)


def record(t, a, outcome=Outcome.PASS):
    t = t.record_intent(ExecutionIntent(a.id,a.digest,D),expected_revision=t.revision)
    return t.record_result(ExecutionResult(a.id, outcome, D if outcome is not Outcome.UNKNOWN else None), expected_revision=t.revision)


@pytest.mark.parametrize("value", ["", "/etc/passwd", "../secret", "a/../b", "a//b", "a/./b", "a/", "a\\b", "a\x00b", ".git/config", "C:/a", "a\nb"])
def test_relative_path_rejects_escape(value):
    with pytest.raises(InvariantViolation):
        RelativePath(value)


def test_valid_values_and_identity():
    assert RelativePath("src/main.py").value == "src/main.py"
    assert P != TaskId(P.value)
    with pytest.raises(FrozenInstanceError):
        P.value = UUID(int=4)
    with pytest.raises(InvariantViolation):
        ProjectId(UUID(int=0))
    with pytest.raises(InvariantViolation):
        Digest("ABC")
    with pytest.raises(InvariantViolation):
        ResourceLimits(0, 100, 100)
    with pytest.raises(InvariantViolation):
        PolicyVersion(True)
    assert ResourceLimits(60, 512, 100).max_processes == 64


def test_budget_limits_and_unknown():
    b = Budget(100).reserve(60)
    with pytest.raises(BudgetExceeded):
        b.reserve(41)
    b = b.settle(60, 70)
    assert b.spent == 70 and b.reserved == 0
    with pytest.raises(BudgetExceeded):
        b.mark_unknown().reserve(1)
    with pytest.raises(InvariantViolation):
        b.settle(1, 0)
    with pytest.raises(BudgetExceeded):
        Budget(100).reserve(100).settle(100, 110).reserve(1)


def test_action_binding_and_immutable_payload():
    a = action(kind=ActionKind.APPLY_PATCH, payload=PathPayload(RelativePath("src/x"), D, D))
    assert a.digest == a.digest
    assert replace(a, payload=PathPayload(RelativePath("src/y"), D, D)).digest != a.digest
    with pytest.raises(FrozenInstanceError):
        a.payload.path = RelativePath("other")
    with pytest.raises(InvariantViolation):
        action(kind=ActionKind.APPLY_PATCH, payload=PathPayload(RelativePath("src/x"), D))
    with pytest.raises(InvariantViolation):
        action(kind="shell")
    with pytest.raises(InvariantViolation):
        ProfilePayload("bash -c evil", D)


@pytest.mark.parametrize("case", ["duplicate", "missing", "cycle", "cross_project", "cross_task", "empty"])
def test_invalid_plans(case):
    a = action()
    b = action(11, deps=(a.id,))
    bad = {"duplicate": (a,a), "missing": (b,), "cycle": (replace(a, depends_on=(b.id,)),b),
           "cross_project": (replace(a, project_id=ProjectId(UUID(int=99))),),
           "cross_task": (replace(a, task_id=TaskId(UUID(int=99))),), "empty": ()}[case]
    with pytest.raises(InvalidPlan):
        plan(*bad)


def test_dag_order_and_task_completion():
    a = action(); b = action(11, ActionKind.TEST, (a.id,))
    t = running(b,a)
    assert t.ready_actions() == (a,)
    with pytest.raises(InvalidTransition):
        record(t,b)
    t = record(t,a)
    assert t.ready_actions() == (b,)
    t = record(t,b)
    t = step(t,Event.VALIDATE)
    with pytest.raises(InvalidTransition):
        step(t,Event.COMPLETE)
    t = step(t,Event.COMPLETE,evidence=D)
    assert t.state is TaskState.COMPLETED and t.validation_evidence == D
    assert t.ready_actions() == ()
    for event in Event:
        with pytest.raises(InvalidTransition):
            step(t,event)


@pytest.mark.parametrize("outcome", [Outcome.FAIL, Outcome.SKIP, Outcome.ERROR, Outcome.TIMEOUT, Outcome.CANCELLED])
def test_nonpass_cannot_complete(outcome):
    a = action(); b = action(11, ActionKind.TEST, (a.id,))
    t = record(running(a,b),a,outcome)
    assert not t.ready_actions()
    t = step(t,Event.VALIDATE)
    with pytest.raises(InvalidTransition):
        step(t,Event.COMPLETE,evidence=D)


def test_result_evidence_required():
    with pytest.raises(InvariantViolation):
        ExecutionResult(action().id, Outcome.PASS)
    with pytest.raises(InvariantViolation):
        ExecutionResult(action().id, Outcome.PASS, D, 1)
    with pytest.raises(InvariantViolation):
        ExecutionResult(action().id, Outcome.UNKNOWN, artifacts=(Artifact(RelativePath("x"), D, 1),))


def test_build_pass_not_test_pass():
    a = action(); b = action(11, ActionKind.TEST, (a.id,))
    t = record(running(a,b),a)
    with pytest.raises(InvalidTransition):
        step(t, Event.VALIDATE)
    with pytest.raises(InvalidTransition):
        step(t, Event.COMPLETE, evidence=D)


def test_retry_limit_and_action_id_reuse():
    a = action(); t = step(record(running(a,max_retries=1),a,Outcome.FAIL), Event.VALIDATE)
    with pytest.raises(InvalidPlan):
        step(t,Event.CORRECT,plan=plan(a,revision=2))
    b = action(11)
    t = step(t,Event.CORRECT,plan=plan(b,revision=2))
    assert t.retries == 1 and t.retired_ids == frozenset({a.id}) and not t.results
    t = step(record(step(t,Event.START),b,Outcome.FAIL),Event.VALIDATE)
    with pytest.raises(InvalidTransition):
        step(t,Event.CORRECT,plan=plan(action(12),revision=3))


def test_unknown_blocks_dispatch_and_requires_reconciliation():
    a = action(); b = action(11)
    t = record(running(a,b),a,Outcome.UNKNOWN)
    assert not t.ready_actions()
    with pytest.raises(InvalidTransition):
        step(t,Event.VALIDATE)
    t = step(t,Event.PAUSE)
    for event in (Event.RESUME, Event.REPLAN):
        with pytest.raises(InvalidTransition):
            step(t,event,evidence=D)
    t = t.reconcile_unknown(ExecutionResult(a.id,Outcome.PASS,D),expected_revision=t.revision,recovery_evidence=D)
    t = step(t,Event.RESUME,evidence=D)
    assert t.ready_actions() == (b,)


def test_cancel_and_revision_guard():
    t = running(action())
    with pytest.raises(RevisionConflict):
        t.transition(Event.CANCEL,expected_revision=0)
    t = step(t,Event.CANCEL)
    assert not t.ready_actions()
    with pytest.raises(InvalidTransition):
        step(t,Event.STOPPED)
    t = step(t,Event.STOPPED,evidence=D)
    assert t.state is TaskState.CANCELLED
    with pytest.raises(InvalidTransition):
        step(t,Event.START)


def test_waiting_approval_and_replan():
    t = step(running(action()),Event.REVIEW)
    assert not t.ready_actions()
    with pytest.raises(InvalidTransition):
        step(t,Event.APPROVED)
    t = step(t,Event.PAUSE)
    t = step(t,Event.REPLAN,evidence=D)
    t = step(t,Event.ACCEPT_PLAN,plan=plan(action(12),revision=2))
    assert t.state is TaskState.READY


def test_policy_default_deny_and_mandatory_review():
    a = action(); p = Policy(P,V,U,frozenset({ActionKind.BUILD,ActionKind.DELETE}))
    assert p.evaluate(U,PROJECT,a) is Decision.ALLOW
    assert p.evaluate(ActorId(UUID(int=98)),PROJECT,a) is Decision.DENY
    assert p.evaluate(U,replace(PROJECT,policy_version=PolicyVersion(2)),a) is Decision.DENY
    assert p.evaluate(U,PROJECT,action(kind=ActionKind.TEST)) is Decision.DENY
    delete = action(kind=ActionKind.DELETE,payload=PathPayload(RelativePath("x"),D))
    assert p.evaluate(U,PROJECT,delete) is Decision.REVIEW
    assert p.evaluate(U,PROJECT,replace(a,project_id=ProjectId(UUID(int=98)))) is Decision.DENY


def approval(a):
    return Approval(ApprovalId(UUID(int=4)),U,P,a.id,a.digest,V,NOW,NOW+timedelta(minutes=5))


@pytest.mark.parametrize("case", ["expired", "future", "revoked", "used", "actor", "action", "payload", "policy", "project"])
def test_approval_negative(case):
    a = action(); ap = approval(a); actor = U; project = PROJECT; now = NOW
    if case == "expired": now += timedelta(minutes=5)
    if case == "future": now -= timedelta(seconds=1)
    if case == "revoked": ap = ap.revoke()
    if case == "used": ap = ap.consume(U,PROJECT,a,NOW)
    if case == "actor": actor = ActorId(UUID(int=99))
    if case == "action": a = action(11)
    if case == "payload": a = replace(a,payload=ProfilePayload("different", D))
    if case == "policy": project = replace(PROJECT,policy_version=PolicyVersion(2))
    if case == "project": project = replace(PROJECT,id=ProjectId(UUID(int=99)))
    with pytest.raises(ApprovalInvalid):
        ap.consume(actor,project,a,now)


def test_approval_consumption_returns_new_state():
    a = action(); ap = approval(a)
    consumed = ap.consume(U,PROJECT,a,NOW)
    assert consumed.consumed_at == NOW and ap.consumed_at is None


def test_memory_provenance():
    m = MemoryEntry(P,D,KnowledgeClass.HYPOTHESIS,1,D)
    assert m.classification is KnowledgeClass.HYPOTHESIS
    with pytest.raises(InvariantViolation):
        MemoryEntry(P,D,"fact",1,D)


def test_domain_import_boundary():
    allowed = {"dataclasses","datetime","enum","hashlib","json","re","uuid"}
    for path in (Path(__file__).resolve().parents[2]/"src/sofia/domain").glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node,ast.Import):
                assert all(n.name.split('.')[0] in allowed for n in node.names)
            elif isinstance(node,ast.ImportFrom) and node.level == 0:
                assert node.module.split('.')[0] in allowed


def test_intent_required_and_blocks_dispatch():
    a = action(); b = action(11); t = running(a,b)
    assert t.action_state(a.id) is ActionState.PENDING
    with pytest.raises(InvalidTransition):
        t.record_result(ExecutionResult(a.id,Outcome.PASS,D),expected_revision=t.revision)
    with pytest.raises(InvalidTransition):
        t.record_intent(ExecutionIntent(a.id,D,D),expected_revision=t.revision)
    t = t.record_intent(ExecutionIntent(a.id,a.digest,D),expected_revision=t.revision)
    assert t.action_state(a.id) is ActionState.INTENT_RECORDED and not t.ready_actions()
    with pytest.raises(InvalidTransition):
        t.record_intent(ExecutionIntent(b.id,b.digest,D),expected_revision=t.revision)
    t = t.record_result(ExecutionResult(a.id,Outcome.PASS,D),expected_revision=t.revision)
    assert t.action_state(a.id) is ActionState.OBSERVED and t.ready_actions() == (b,)


def test_intent_recovery_and_cancel():
    a = action(); t = running(a)
    t = t.record_intent(ExecutionIntent(a.id,a.digest,D),expected_revision=t.revision)
    t = step(t,Event.PAUSE)
    with pytest.raises(InvalidTransition):
        step(t,Event.RESUME,evidence=D)
    t = t.record_result(ExecutionResult(a.id,Outcome.UNKNOWN),expected_revision=t.revision)
    assert t.action_state(a.id) is ActionState.UNKNOWN
    t = step(t,Event.CANCEL)
    with pytest.raises(InvalidTransition):
        step(t,Event.STOPPED,evidence=D)
    t = t.reconcile_unknown(ExecutionResult(a.id,Outcome.CANCELLED,D),expected_revision=t.revision,recovery_evidence=D)
    t = step(t,Event.STOPPED,evidence=D)
    assert t.state is TaskState.CANCELLED


def test_profile_digest_change_invalidates_approval():
    a = action(); ap = approval(a)
    new = replace(a,payload=ProfilePayload("default",Digest.of(b"changed definition")))
    with pytest.raises(ApprovalInvalid):
        ap.consume(U,PROJECT,new,NOW)


@pytest.mark.parametrize("state", list(TERMINAL))
def test_terminal_states_no_transitions(state):
    a = action()
    if state is TaskState.COMPLETED:
        t = step(step(record(running(a),a),Event.VALIDATE),Event.COMPLETE,evidence=D)
    elif state is TaskState.FAILED:
        t = step(running(a),Event.FAIL,evidence=D)
    else:
        t = step(step(running(a),Event.CANCEL),Event.STOPPED,evidence=D)
    for event in Event:
        with pytest.raises(InvalidTransition):
            step(t,event)


def test_read_payload_and_plan_digest():
    a = action(kind=ActionKind.READ_FILE,payload=PathPayload(RelativePath("src/x")))
    b = action(11)
    assert plan(a,b).digest != plan(b,a).digest
    assert plan(a).digest != plan(a,revision=2).digest
    t = record(running(a,b),a)
    assert t.action_state(b.id) is ActionState.PENDING


def test_recovery_rejects_unrelated_or_unproven_evidence():
    a = action(); t = step(record(running(a),a,Outcome.UNKNOWN),Event.PAUSE)
    with pytest.raises(InvalidTransition):
        t.reconcile_unknown(ExecutionResult(a.id,Outcome.FAIL,D),expected_revision=t.revision,recovery_evidence=Digest.of(b"other"))


def test_missing_plan_and_waiting_approval_positive_path():
    t = step(Task(T,P,"goal"),Event.PLAN)
    with pytest.raises(InvalidPlan):
        step(t,Event.ACCEPT_PLAN)
    t = step(running(action()),Event.REVIEW)
    t = step(t,Event.APPROVED,evidence=D)
    assert t.state is TaskState.RUNNING


def test_rehydration_rejects_result_without_dependency():
    a=action(); b=action(11,deps=(a.id,)); t=running(a,b)
    with pytest.raises(InvariantViolation):
        replace(t,results=(ExecutionResult(b.id,Outcome.PASS,D),))
