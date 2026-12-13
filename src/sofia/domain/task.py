"""Task aggregate. Mutations return new snapshots, persistence is a later port."""
from dataclasses import dataclass, replace
from enum import Enum
from .entities import Action, Plan, ExecutionResult, ExecutionIntent, ActionState, Outcome
from .errors import InvalidTransition, InvalidPlan, RevisionConflict
from .values import TaskId, ProjectId, ActionId, Digest, require, uint


class TaskState(str, Enum):
    CREATED = "created"
    PLANNING = "planning"
    READY = "ready"
    RUNNING = "running"
    WAITING_APPROVAL = "waiting_approval"
    PAUSED = "paused"
    VALIDATING = "validating"
    CANCELLING = "cancelling"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


TERMINAL = frozenset({TaskState.COMPLETED, TaskState.FAILED, TaskState.CANCELLED})


class Event(str, Enum):
    PLAN = "plan"
    ACCEPT_PLAN = "accept_plan"
    START = "start"
    REVIEW = "review"
    APPROVED = "approved"
    PAUSE = "pause"
    RESUME = "resume"
    REPLAN = "replan"
    VALIDATE = "validate"
    COMPLETE = "complete"
    CORRECT = "correct"
    FAIL = "fail"
    CANCEL = "cancel"
    STOPPED = "stopped"


_TRANSITIONS = {
    (TaskState.CREATED, Event.PLAN): TaskState.PLANNING,
    (TaskState.PLANNING, Event.ACCEPT_PLAN): TaskState.READY,
    (TaskState.READY, Event.START): TaskState.RUNNING,
    (TaskState.RUNNING, Event.REVIEW): TaskState.WAITING_APPROVAL,
    (TaskState.WAITING_APPROVAL, Event.APPROVED): TaskState.RUNNING,
    (TaskState.WAITING_APPROVAL, Event.PAUSE): TaskState.PAUSED,
    (TaskState.RUNNING, Event.PAUSE): TaskState.PAUSED,
    (TaskState.PAUSED, Event.RESUME): TaskState.RUNNING,
    (TaskState.PAUSED, Event.REPLAN): TaskState.PLANNING,
    (TaskState.RUNNING, Event.VALIDATE): TaskState.VALIDATING,
    (TaskState.VALIDATING, Event.COMPLETE): TaskState.COMPLETED,
    (TaskState.VALIDATING, Event.CORRECT): TaskState.READY,
    (TaskState.CANCELLING, Event.STOPPED): TaskState.CANCELLED,
    **{(s, Event.FAIL): TaskState.FAILED for s in (TaskState.PLANNING, TaskState.RUNNING, TaskState.VALIDATING, TaskState.CANCELLING)},
    **{(s, Event.CANCEL): TaskState.CANCELLING for s in TaskState if s not in TERMINAL and s is not TaskState.CANCELLING},
}


@dataclass(frozen=True, slots=True)
class Task:
    id: TaskId
    project_id: ProjectId
    goal: str
    state: TaskState = TaskState.CREATED
    revision: int = 0
    plan: Plan | None = None
    results: tuple[ExecutionResult, ...] = ()
    intent: ExecutionIntent | None = None
    retired_ids: frozenset[ActionId] = frozenset()
    retries: int = 0
    max_retries: int = 3
    validation_evidence: Digest | None = None

    def __post_init__(self):
        require(type(self.id) is TaskId and type(self.project_id) is ProjectId and type(self.state) is TaskState, "Invalid task identity")
        require(isinstance(self.goal, str) and bool(self.goal.strip()), "Goal required")
        for n in ("revision", "retries", "max_retries"):
            uint(getattr(self, n), n)
        require(self.retries <= self.max_retries, "Retry limit exceeded")
        require(type(self.results) is tuple and all(type(r) is ExecutionResult for r in self.results), "Invalid results")
        require(type(self.retired_ids) is frozenset and all(type(i) is ActionId for i in self.retired_ids), "Invalid retired IDs")
        require(self.validation_evidence is None or type(self.validation_evidence) is Digest, "Invalid validation evidence")
        require(self.intent is None or type(self.intent) is ExecutionIntent, "Invalid intent")
        if self.plan is None:
            require(self.intent is None and not self.results and self.state not in (TaskState.READY, TaskState.RUNNING, TaskState.WAITING_APPROVAL, TaskState.VALIDATING, TaskState.COMPLETED, TaskState.PAUSED), "Plan required")
        else:
            require(type(self.plan) is Plan and self.plan.task_id == self.id and self.plan.project_id == self.project_id, "Plan scope mismatch")
            ids = {a.id for a in self.plan.actions}
            rids = {r.action_id for r in self.results}
            require(len(rids) == len(self.results) and rids <= ids and not ids & self.retired_ids, "Invalid result or reused action ID")
            passed = {r.action_id for r in self.results if r.outcome is Outcome.PASS}
            require(all(set(a.depends_on) <= passed for a in self.plan.actions if a.id in rids), "Result dependency not passed")
            if self.intent is not None:
                require(self.state in (TaskState.RUNNING, TaskState.CANCELLING, TaskState.PAUSED, TaskState.FAILED), "Intent outside execution or recovery state")
                require(any(a.id == self.intent.action_id and a.digest == self.intent.action_digest and set(a.depends_on) <= passed for a in self.plan.actions) and self.intent.action_id not in rids, "Intent outside current plan")
        if self.state is TaskState.COMPLETED:
            require(self.validation_evidence is not None and self.all_passed, "Completion requires evidence and passing actions")
        else:
            require(self.validation_evidence is None, "Completion evidence outside completed state")

    @property
    def all_passed(self):
        return self.plan is not None and len(self.results) == len(self.plan.actions) and all(r.outcome is Outcome.PASS for r in self.results)

    @property
    def has_unknown(self):
        return any(r.outcome is Outcome.UNKNOWN for r in self.results)

    def _check_revision(self, expected: int):
        if type(expected) is not int or expected != self.revision:
            raise RevisionConflict("Task revision changed")

    def ready_actions(self) -> tuple[Action, ...]:
        if self.state is not TaskState.RUNNING or self.plan is None or self.has_unknown or self.intent is not None:
            return ()
        done = {r.action_id for r in self.results}
        passed = {r.action_id for r in self.results if r.outcome is Outcome.PASS}
        return tuple(a for a in self.plan.actions if a.id not in done and set(a.depends_on) <= passed)

    def action_state(self, action_id: ActionId) -> ActionState:
        require(self.plan is not None and any(a.id == action_id for a in self.plan.actions), "Action outside current plan")
        if self.intent is not None and self.intent.action_id == action_id:
            return ActionState.INTENT_RECORDED
        for result in self.results:
            if result.action_id == action_id:
                return ActionState.UNKNOWN if result.outcome is Outcome.UNKNOWN else ActionState.OBSERVED
        return ActionState.PENDING

    def record_intent(self, intent: ExecutionIntent, *, expected_revision: int):
        self._check_revision(expected_revision)
        if type(intent) is not ExecutionIntent or not any(a.id == intent.action_id and a.digest == intent.action_digest for a in self.ready_actions()):
            raise InvalidTransition("Intent not for a ready action")
        return replace(self, intent=intent, revision=self.revision + 1)

    def record_result(self, result: ExecutionResult, *, expected_revision: int):
        self._check_revision(expected_revision)
        if (self.state not in (TaskState.RUNNING, TaskState.CANCELLING, TaskState.PAUSED) or type(result) is not ExecutionResult or
                self.intent is None or self.intent.action_id != result.action_id):
            raise InvalidTransition("Result not for recorded intent")
        return replace(self, intent=None, results=self.results + (result,), revision=self.revision + 1)

    def reconcile_unknown(self, result: ExecutionResult, *, expected_revision: int, recovery_evidence: Digest):
        """Trusted recovery must establish the outcome; never re-dispatch UNKNOWN."""
        self._check_revision(expected_revision)
        if (self.state not in (TaskState.PAUSED, TaskState.CANCELLING) or type(result) is not ExecutionResult or
                type(recovery_evidence) is not Digest or result.outcome is Outcome.UNKNOWN or
                result.evidence != recovery_evidence or not any(r.action_id == result.action_id and r.outcome is Outcome.UNKNOWN for r in self.results)):
            raise InvalidTransition("Unknown result requires observed reconciliation evidence")
        return replace(self, results=tuple(result if r.action_id == result.action_id else r for r in self.results), revision=self.revision + 1)

    def transition(self, event: Event, *, expected_revision: int, plan: Plan | None = None,
                   evidence: Digest | None = None):
        self._check_revision(expected_revision)
        if type(event) is not Event or (self.state, event) not in _TRANSITIONS:
            raise InvalidTransition("Illegal task transition")
        if (plan is not None) != (event in (Event.ACCEPT_PLAN, Event.CORRECT)):
            raise InvalidPlan("Plan required only for plan acceptance or correction")
        needs_evidence = event in (Event.APPROVED, Event.RESUME, Event.COMPLETE, Event.STOPPED, Event.FAIL, Event.REPLAN)
        if (needs_evidence and type(evidence) is not Digest) or (not needs_evidence and evidence is not None):
            raise InvalidTransition("Transition evidence missing or unexpected")
        if self.intent is not None and event in (Event.REVIEW, Event.RESUME, Event.REPLAN, Event.VALIDATE, Event.CORRECT, Event.COMPLETE, Event.STOPPED):
            raise InvalidTransition("Resolve outstanding intent first")
        if self.has_unknown and event in (Event.RESUME, Event.REPLAN, Event.VALIDATE, Event.CORRECT, Event.COMPLETE):
            raise InvalidTransition("Reconcile unknown result first")
        changes = {"state": _TRANSITIONS[(self.state, event)], "revision": self.revision + 1}
        if plan is not None:
            prior = self.plan.revision if self.plan else 0
            retired = self.retired_ids | (frozenset(a.id for a in self.plan.actions) if self.plan else frozenset())
            if type(plan) is not Plan or plan.task_id != self.id or plan.project_id != self.project_id or plan.revision != prior + 1 or any(a.id in retired for a in plan.actions):
                raise InvalidPlan("New plan revision and fresh action identities required")
            changes.update(plan=plan, results=(), retired_ids=retired)
        if event is Event.CORRECT:
            if self.retries >= self.max_retries:
                raise InvalidTransition("Correction limit reached")
            changes["retries"] = self.retries + 1
        if event is Event.VALIDATE and (self.plan is None or not self.results or self.ready_actions()):
            raise InvalidTransition("Finish ready actions before validation")
        if event is Event.STOPPED and self.has_unknown:
            raise InvalidTransition("Reconcile unknown result before cancellation")
        if event is Event.COMPLETE:
            if not self.all_passed:
                raise InvalidTransition("Not all planned actions passed")
            changes["validation_evidence"] = evidence
        return replace(self, **changes)
