"""Project access and scoped metadata only; registration is administrative."""
from sofia.domain import MemoryEntry
from sofia.domain.errors import AccessDenied, InvalidTransition
from .common import Core

class ProjectService(Core):
    def get(self, scope):
        with self.uow.transaction():
            return self.access(scope)[0]

class MemoryService(Core):
    def append(self, scope, task_id, entry):
        with self.uow.project_guard(scope.project), self.uow.transaction():
            task, _, _ = self.load(scope, task_id)
            if type(entry) is not MemoryEntry or entry.project_id != scope.project:
                raise AccessDenied('Memory scope mismatch')
            self.uow.memory.append(entry)
            self.audit(scope, task, 'memory_appended', evidence=entry.content_digest)
            return entry

    def query(self, scope):
        with self.uow.transaction():
            self.access(scope)
            return self.uow.memory.query(scope.project)
