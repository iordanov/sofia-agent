"""Typed entry points share the same authorization and execution path."""
from sofia.domain import ActionKind

class BuildService:
    def __init__(self, dispatcher):
        self.dispatcher = dispatcher
    def build(self, scope, task_id, approval_id=None):
        return self.dispatcher.step(scope, task_id, approval_id, expected_kind=ActionKind.BUILD)

class TestService:
    def __init__(self, dispatcher):
        self.dispatcher = dispatcher
    __test__ = False
    def run(self, scope, task_id, approval_id=None):
        return self.dispatcher.step(scope, task_id, approval_id, expected_kind=ActionKind.TEST)
