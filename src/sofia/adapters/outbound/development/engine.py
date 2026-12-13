"""Offline Development Engine: actual virtual edits, never real build/test/Git execution."""
from sofia.domain import (Action, ActionKind, Decision, Digest, PathPayload, RelativePath,
                          ExecutionIntent, ExecutionResult, Outcome, Artifact)
from sofia.application.dto import AuthorizedAction, StopReport
from sofia.application.errors import SandboxUnavailable, PersistenceError
from sofia.domain.errors import AccessDenied, RevisionConflict
from .manifest import ABSENT, canonical, changes, unpack
from .workspace import VirtualWorkspace


class DevelopmentEngine:
    def __init__(self, workspace):
        if type(workspace) is not VirtualWorkspace:
            raise ValueError('Virtual workspace required')
        self.workspace = workspace
        self.uow = workspace.uow
        self.authorizer = workspace.authorizer

    def _restore_allowed(self, spec, project, before, after):
        # Restore must not bypass file-level policy. It is also independently
        # authorized as a pinned RESTORE profile by BoundaryAuthorizer.
        _, policy = self.authorizer.security.access(spec.scope)
        for item in changes(before, after):
            path = RelativePath(item['path'])
            kind = ActionKind.DELETE if item['after'] is None else ActionKind.APPLY_PATCH
            payload = PathPayload(path, Digest(item['before']) if item['before'] else ABSENT,
                                  Digest(item['after']) if kind is ActionKind.APPLY_PATCH else None)
            probe = Action(spec.action.id, spec.action.task_id, project.id, kind, payload)
            if self.authorizer.security.evaluate(policy, spec.scope, project, probe) is Decision.DENY:
                raise AccessDenied('Restore changes denied path')

    def start(self, spec):
        """Claim, virtual effect and observation in one SQLite transaction.

        Caller holds the project guard (as AgentOrchestrator does). A failed
        transaction never changes the workspace. UNKNOWN remains conservative.
        """
        try:
            if type(spec) is not AuthorizedAction or self.uow.in_transaction:
                raise SandboxUnavailable('Invalid development dispatch')
            action = spec.action
            with self.uow.transaction():
                project, argv = self.authorizer.verify_in_transaction(spec, claim=True, development=True)
                revision, before = self.workspace.check_pin(spec)
                files = self.workspace.snapshot(project.id, before)
                if sum(map(len, files.values())) > spec.limits.disk_bytes:
                    raise PersistenceError('Workspace exceeds action storage limit')
                after = before
                details = {}
                outcome = Outcome.PASS
                if action.kind in (ActionKind.READ_FILE, ActionKind.APPLY_PATCH, ActionKind.DELETE):
                    path = action.payload.path.value
                    old = Digest.of(files[path]) if path in files else ABSENT
                    expected = action.payload.expected_digest
                    if expected is not None and expected != old:
                        raise RevisionConflict('File precondition failed')
                    if action.kind is ActionKind.READ_FILE:
                        if path not in files or len(files[path]) > spec.limits.output_bytes:
                            raise PersistenceError('File unavailable or over output limit')
                        details = {'path': path, 'content_digest': old.value, 'size': len(files[path])}
                    elif action.kind is ActionKind.APPLY_PATCH:
                        base, target, replacement = self.workspace.patch(project.id, action.payload.patch_digest)
                        if base != before or target != action.payload.path:
                            raise RevisionConflict('Patch base or target mismatch')
                        updated = dict(files); updated[path] = replacement
                        if sum(map(len, updated.values())) > spec.limits.disk_bytes:
                            raise PersistenceError('Workspace exceeds action storage limit')
                        after = self.workspace.advance(project.id, revision, before, updated)
                        details = {'changes': changes(files, updated)}
                    else:
                        if path not in files:
                            raise RevisionConflict('Delete target absent')
                        updated = dict(files); del updated[path]
                        after = self.workspace.advance(project.id, revision, before, updated)
                        details = {'changes': changes(files, updated)}
                elif action.kind is ActionKind.RESTORE:
                    target = action.payload.definition_digest
                    updated = self.workspace.snapshot(project.id, target)
                    self._restore_allowed(spec, project, files, updated)
                    if sum(map(len, updated.values())) > spec.limits.disk_bytes:
                        raise PersistenceError('Restore exceeds action storage limit')
                    after = self.workspace.advance(project.id, revision, before, updated)
                    details = {'changes': changes(files, updated), 'restore_target': target.value}
                elif action.kind in (ActionKind.BUILD, ActionKind.TEST):
                    # No process start. SKIP cannot unlock dependent actions.
                    outcome = Outcome.SKIP
                    details = {'argv': list(argv), 'profile': action.payload.profile,
                               'profile_digest': action.payload.definition_digest.value,
                               'executed': False, 'reason': 'worker_not_released'}
                elif action.kind is ActionKind.GIT_COMMIT:
                    # A registered baseline snapshot is the profile digest.
                    baseline = self.workspace.snapshot(project.id, action.payload.definition_digest)
                    outcome = Outcome.SKIP
                    details = {'changes': changes(baseline, files), 'base': action.payload.definition_digest.value,
                               'executed': False, 'reason': 'git_commit_preview_only'}
                else:
                    raise AccessDenied('Unsupported development action')
                raw = canonical({'version': 1, 'project': str(project.id), 'task': str(action.task_id),
                    'action': str(action.id), 'action_digest': action.digest.value, 'authorization': spec.evidence.value,
                    'kind': action.kind.value, 'outcome': outcome.value, 'before': before.value,
                    'after': after.value, 'revision': revision, 'details': details})
                if len(raw) > min(spec.limits.output_bytes, 1000000):
                    raise PersistenceError('Development report too large')
                count = self.uow._run('SELECT count(*) FROM dev_reports WHERE project=?', (str(project.id),)).fetchone()[0]
                if count >= 256:
                    raise PersistenceError('Development report quota exceeded')
                digest = Digest.of(raw)
                self.uow._run('INSERT INTO dev_reports VALUES(?,?,?,?)', (str(action.id), str(project.id), digest.value, raw))
                artifacts = (Artifact(RelativePath('reports/'+str(action.id)+'.json'), digest, len(raw)),) if outcome is Outcome.PASS else ()
                result = ExecutionResult(action.id, outcome, digest, artifacts=artifacts)
                self.uow.intents.record_observed(action.task_id, ExecutionIntent(action.id, action.digest, spec.evidence), result)
                return result
        except Exception:
            # Do not expose source content or DB errors. Orchestrator enters UNKNOWN.
            raise SandboxUnavailable('Development action unavailable or unconfirmed') from None

    def inspect(self, intent):
        if type(intent) is not ExecutionIntent:
            return None
        with self.uow.transaction():
            result = self.uow.intents.observed(intent)
            if result is None:
                return None
            row = self.uow._run('SELECT digest,body,project FROM dev_reports WHERE action=?', (str(intent.action_id),)).fetchone()
            if row is None:
                return None  # not an observation made by this adapter
            digest, raw, project = row
            if Digest.of(raw) != result.evidence or digest != result.evidence.value:
                raise PersistenceError('Development observation report mismatch')
            obj = unpack(raw, 1000000)
            if (type(obj) is not dict or obj.get('action') != str(intent.action_id) or
                obj.get('project') != project or obj.get('action_digest') != intent.action_digest.value or
                obj.get('authorization') != intent.authorization_evidence.value or obj.get('outcome') != result.outcome.value):
                raise PersistenceError('Development observation binding mismatch')
            return result

    def stop(self, task):
        # No worker handles. Never fabricate successful cancellation evidence.
        return StopReport(False)


class OfflineValidator:
    """Do not conflate workspace edits or previews with a validated software build."""
    def validate(self, task):
        return None
