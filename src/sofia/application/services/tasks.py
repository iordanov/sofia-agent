from sofia.domain import Task, TaskId, Event, Budget, Digest, TaskState
from sofia.domain.errors import InvalidTransition, InvalidPlan
from .common import Core
from ..ports import IdGenerator

MAX_PLAN_ACTIONS = 256

def check_plan_size(plan):
    from sofia.domain import Plan
    if type(plan) is not Plan or len(plan.actions) > MAX_PLAN_ACTIONS:
        raise InvalidPlan('Plan exceeds application bounds or is invalid')

class TaskService(Core):
    def __init__(self, uow, clock, ids: IdGenerator, *, security=None):
        super().__init__(uow, clock, security=security)
        self.ids = ids

    def create(self, scope, goal, budget_limit=0):
        with self.uow.project_guard(scope.project), self.uow.transaction():
            self.access(scope)
            task = Task(TaskId(self.ids.new()), scope.project, goal)
            self.uow.tasks.add(task)
            self.uow.budgets.add(task.id, Budget(budget_limit))
            self.audit(scope, task, 'created')
            return task

    def get(self, scope, task_id):
        with self.uow.transaction():
            return self.load(scope, task_id)[0]

    def _transition(self, scope, task_id, event, kind, **kwargs):
        with self.uow.project_guard(scope.project), self.uow.transaction():
            task, project, policy = self.load(scope, task_id)
            if "plan" in kwargs:
                self.security.check_plan(policy, scope, project, kwargs["plan"])
            return self.move(scope, task, event, kind, **kwargs)

    def begin_plan(self, scope, task_id):
        return self._transition(scope, task_id, Event.PLAN, 'plan')

    def accept_plan(self, scope, task_id, plan):
        check_plan_size(plan)
        return self._transition(scope, task_id, Event.ACCEPT_PLAN, 'accepted', plan=plan)

    def start(self, scope, task_id):
        return self._transition(scope, task_id, Event.START, 'started')

    def pause(self, scope, task_id):
        return self._transition(scope, task_id, Event.PAUSE, 'paused')

    def correct(self, scope, task_id, plan):
        check_plan_size(plan)
        return self._transition(scope, task_id, Event.CORRECT, 'corrected', plan=plan)

    def fail(self, scope, task_id, evidence):
        # Trusted operator failure report; cannot abandon a live intent.
        with self.uow.project_guard(scope.project), self.uow.transaction():
            task, _, _ = self.load(scope, task_id)
            if task.intent or task.has_unknown:
                raise InvalidTransition('Recover execution before failure')
            return self.move(scope, task, Event.FAIL, 'failed', evidence=evidence)
