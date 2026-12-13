"""SQLite virtual workspace. Admin staging methods are not exposed to model or RPC.

No import/export from a host path, no subprocess, no Git writes. Database owner is
trusted, as in the v0.8 storage adapter. All mutations require local fencing.
"""
from sofia.domain import Action, ActionId, ProjectId, Digest, RelativePath, Decision
from sofia.domain.errors import RevisionConflict, AccessDenied
from sofia.application.dto import Scope
from sofia.application.errors import PersistenceError, NotFound
from sofia.adapters.outbound.storage import SQLiteUnitOfWork
from sofia.adapters.outbound.linux import BoundaryAuthorizer
from .manifest import encode_snapshot, decode_snapshot, encode_patch, decode_patch


class VirtualWorkspace:
    def __init__(self, uow, authorizer):
        if type(uow) is not SQLiteUnitOfWork or type(authorizer) is not BoundaryAuthorizer or authorizer.uow is not uow:
            raise ValueError('Strict SQLite development configuration required')
        self.uow, self.authorizer = uow, authorizer

    def _one(self, sql, args):
        row = self.uow._run(sql, args).fetchone()
        if row is None:
            raise NotFound('Development record not found')
        return row

    def _key(self, project):
        if type(project) is not ProjectId:
            raise PersistenceError('Invalid workspace identity')
        self.uow.projects.get(project)
        return str(project)

    def _store(self, table, project, raw):
        # Only fixed table names from trusted calls, never client input.
        self.uow.require_project_guard(project)
        if table not in ('dev_snapshots', 'dev_patches'):
            raise PersistenceError('Invalid development table')
        key, digest = self._key(project), Digest.of(raw)
        row = self.uow._run(f'SELECT body FROM {table} WHERE project=? AND digest=?', (key, digest.value)).fetchone()
        if row is not None:
            if row != (raw,):
                raise PersistenceError('Development object mismatch')
        else:
            count = self._one(f'SELECT count(*) FROM {table} WHERE project=?', (key,))[0]
            if count >= 64:
                raise PersistenceError('Development history quota exceeded')
            self.uow._run(f'INSERT INTO {table} VALUES(?,?,?)', (key, digest.value, raw))
        return digest

    def seed(self, project, files):
        """Trusted one-time initialization from explicit bytes, not a filesystem scan."""
        raw = encode_snapshot(files)
        with self.uow.project_guard(project), self.uow.transaction():
            key = self._key(project)
            if self.uow._run('SELECT 1 FROM dev_heads WHERE project=?', (key,)).fetchone():
                raise RevisionConflict('Workspace already initialized')
            digest = self._store('dev_snapshots', project, raw)
            self.uow._run('INSERT INTO dev_heads VALUES(?,?,?)', (key, 0, digest.value))
            return digest

    def head(self, project):
        revision, digest = self._one('SELECT revision,digest FROM dev_heads WHERE project=?', (self._key(project),))
        return revision, Digest(digest)

    def snapshot(self, project, digest):
        if type(digest) is not Digest:
            raise PersistenceError('Invalid snapshot identity')
        raw = self._one('SELECT body FROM dev_snapshots WHERE project=? AND digest=?', (self._key(project), digest.value))[0]
        if Digest.of(raw) != digest:
            raise PersistenceError('Snapshot digest mismatch')
        return decode_snapshot(raw)

    def stage_patch(self, scope, path, replacement):
        """Trusted offline staging; exact replacement bytes are bound to head and path."""
        from sofia.domain import ActionKind
        from sofia.application.security import Role
        if type(scope) is not Scope or type(path) is not RelativePath:
            raise AccessDenied('Invalid staging scope')
        with self.uow.project_guard(scope.project), self.uow.transaction():
            project, policy = self.authorizer.security.access(scope)
            rules = self.authorizer.engine.rules_for(project.id)
            if (Role.OPERATOR not in rules.roles(scope.actor) or ActionKind.APPLY_PATCH not in policy.allowed or
                not any(ActionKind.APPLY_PATCH in rule.kinds and (path.value == rule.prefix.value or path.value.startswith(rule.prefix.value + '/')) for rule in rules.paths)):
                raise AccessDenied('Patch staging denied')
            _, base = self.head(project.id)
            return self._store('dev_patches', project.id, encode_patch(base, path, replacement))

    def patch(self, project, digest):
        if type(digest) is not Digest:
            raise PersistenceError('Invalid patch digest')
        raw = self._one('SELECT body FROM dev_patches WHERE project=? AND digest=?', (self._key(project), digest.value))[0]
        if Digest.of(raw) != digest:
            raise PersistenceError('Patch digest mismatch')
        return decode_patch(raw)

    def pin(self, scope, action):
        """Trusted operator pins current snapshot/revision before dispatch, once only."""
        if type(scope) is not Scope or type(action) is not Action:
            raise AccessDenied('Invalid pin request')
        with self.uow.project_guard(scope.project), self.uow.transaction():
            project, policy = self.authorizer.security.access(scope)
            task = self.uow.tasks.get(action.task_id)
            if (task.project_id != project.id or task.plan is None or action not in task.plan.actions or
                task.intent is not None or any(r.action_id == action.id for r in task.results) or
                self.authorizer.security.evaluate(policy, scope, project, action) is Decision.DENY):
                raise AccessDenied('Action pin denied')
            revision, snapshot = self.head(project.id)
            if self.uow._run('SELECT 1 FROM dev_pins WHERE action=?', (str(action.id),)).fetchone():
                raise RevisionConflict('Action already pinned')
            self.uow._run('INSERT INTO dev_pins VALUES(?,?,?,?,?,?,?,?)', (str(action.id), str(task.id), str(project.id), action.digest.value, str(scope.actor), policy.version.value, snapshot.value, revision))
            return revision, snapshot

    def check_action_pin(self, scope, action, policy_version):
        revision, snapshot = self.head(action.project_id)
        row = self._one('SELECT task,project,action_digest,actor,policy_version,snapshot,revision FROM dev_pins WHERE action=?', (str(action.id),))
        if scope.project != action.project_id or row != (str(action.task_id), str(action.project_id), action.digest.value, str(scope.actor), policy_version.value, snapshot.value, revision):
            raise RevisionConflict('Workspace pin stale or mismatched')
        return revision, snapshot

    def check_pin(self, spec):
        return self.check_action_pin(spec.scope, spec.action, spec.policy_version)

    def advance(self, project, revision, before, files):
        self.uow.require_project_guard(project)
        if self.head(project) != (revision, before):
            raise RevisionConflict('Workspace head changed')
        after = self._store('dev_snapshots', project, encode_snapshot(files))
        self.uow._run('UPDATE dev_heads SET revision=?,digest=? WHERE project=?', (revision+1, after.value, str(project)))
        return after

    def report(self, project, action_id):
        """Trusted local inspection, no public content export route."""
        if type(action_id) is not ActionId:
            raise PersistenceError('Invalid report identity')
        digest, raw = self._one('SELECT digest,body FROM dev_reports WHERE project=? AND action=?', (self._key(project), str(action_id)))
        if Digest.of(raw).value != digest:
            raise PersistenceError('Report digest mismatch')
        return raw
