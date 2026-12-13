"""Local SQLite persistence, no live API or worker composition.

Trust boundary: dedicated service UID, private directory on local filesystem,
no other writers under that UID. File locks are never unlinked or stolen.
"""
from contextlib import contextmanager
from dataclasses import replace
import fcntl
import os
from pathlib import Path
import sqlite3
import stat
from threading import local
from sofia.domain import (Project, ProjectId, ActorId, Task, TaskId, Policy, Approval, ApprovalId,
    ActionId, ExecutionIntent, ExecutionResult, MemoryEntry, Budget, Outcome, Digest)
from sofia.domain.errors import RevisionConflict
from sofia.application.dto import AuditEvent
from sofia.application.security.gateway import SecurityEvent
from sofia.application.errors import PersistenceError, NotFound, LeaseConflict
from .codec import encode, decode
from .schema import migrate


def _id(value, cls):
    if type(value) is not cls: raise PersistenceError('Invalid record identity')
    return str(value)

def _typed(value, cls):
    if type(value) is not cls: raise PersistenceError('Invalid record type')
    return value

def _private_dir(path):
    p=Path(path).absolute()
    # Reject symlinked components (administratively controlled parents are required).
    if p.resolve() != p: raise PersistenceError('Unsafe state directory')
    try:
        s=p.lstat()
        if not stat.S_ISDIR(s.st_mode) or s.st_uid != os.geteuid() or stat.S_IMODE(s.st_mode)!=0o700:
            raise PersistenceError('State directory must be owned and mode 0700')
        return p
    except OSError: raise PersistenceError('State directory unavailable') from None

def _file(path, exclusive=False, create=True):
    flags=os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK
    if create: flags |= os.O_CREAT
    if exclusive: flags |= os.O_EXCL
    try:
        fd=os.open(path,flags,0o600)
        s=os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_uid != os.geteuid() or stat.S_IMODE(s.st_mode)!=0o600 or s.st_nlink!=1:
            os.close(fd); raise PersistenceError('Unsafe state file')
        return fd
    except OSError: raise PersistenceError('State file unavailable') from None

class _Repo:
    def __init__(self,uow): self.uow=uow
    def run(self,sql,args=()): return self.uow._run(sql,args)
    def one(self,sql,args):
        row=self.run(sql,args).fetchone()
        if row is None: raise NotFound('Record not found')
        return row
    def insert(self,sql,args):
        try: self.run(sql,args)
        except sqlite3.IntegrityError: raise RevisionConflict('Record conflict') from None

class _Projects(_Repo):
    def get(self,project):
        key=_id(project,ProjectId)
        obj=decode(self.one('SELECT body FROM projects WHERE id=?',(key,))[0],Project)
        if obj.id!=project: raise PersistenceError('Project binding mismatch')
        return obj
    def add(self,project):
        _typed(project,Project); self.insert('INSERT INTO projects VALUES(?,?)',(str(project.id),encode(project)))

class _Policies(_Repo):
    def get(self,project,actor):
        key=(_id(project,ProjectId),_id(actor,ActorId))
        obj=decode(self.one('SELECT body FROM policies WHERE project=? AND actor=?',key)[0],Policy)
        if (obj.project_id,obj.actor_id)!=(project,actor): raise PersistenceError('Policy binding mismatch')
        return obj
    def add(self,policy):
        _typed(policy,Policy)
        if self.uow.projects.get(policy.project_id).policy_version!=policy.version: raise RevisionConflict('Policy version mismatch')
        self.insert('INSERT INTO policies VALUES(?,?,?)',(str(policy.project_id),str(policy.actor_id),encode(policy)))

class _Tasks(_Repo):
    @staticmethod
    def _values(task):
        from sofia.application.security.context import require_safe_context
        require_safe_context(task.goal.encode('utf-8'))
        return (str(task.project_id),task.revision,int(task.intent is not None or task.has_unknown),encode(task))
    def get(self,task):
        row=self.one('SELECT project,revision,unresolved,body FROM tasks WHERE id=?',(_id(task,TaskId),))
        obj=decode(row[3],Task)
        if obj.id!=task or self._values(obj)!=row: raise PersistenceError('Task binding mismatch')
        return obj
    def add(self,task):
        _typed(task,Task)
        if task.revision!=0: raise RevisionConflict('Initial revision required')
        self.insert('INSERT INTO tasks VALUES(?,?,?,?,?)',(str(task.id),*self._values(task)))
    def save(self,task,expected_revision):
        _typed(task,Task); before=self.get(task.id)
        if type(expected_revision) is not int or before.revision!=expected_revision or task.revision!=expected_revision+1 or before.project_id!=task.project_id:
            raise RevisionConflict('Task revision conflict')
        self.run('UPDATE tasks SET project=?,revision=?,unresolved=?,body=? WHERE id=?',(*self._values(task),str(task.id)))
    def unresolved(self,project,excluding):
        # Decode and verify the index rather than trusting a possibly inconsistent flag.
        rows=self.run('SELECT id FROM tasks WHERE project=? AND id<>?',(_id(project,ProjectId),_id(excluding,TaskId))).fetchall()
        from uuid import UUID
        return any(t.intent is not None or t.has_unknown for t in (self.get(TaskId(UUID(r[0]))) for r in rows))

class _Approvals(_Repo):
    def get(self,approval):
        project,raw=self.one('SELECT project,body FROM approvals WHERE id=?',(_id(approval,ApprovalId),))
        obj=decode(raw,Approval)
        if obj.id!=approval or str(obj.project_id)!=project: raise PersistenceError('Approval binding mismatch')
        return obj
    def add(self,approval):
        _typed(approval,Approval)
        if approval.revoked or approval.consumed_at is not None: raise RevisionConflict('Initial approval required')
        self.insert('INSERT INTO approvals VALUES(?,?,?)',(str(approval.id),str(approval.project_id),encode(approval)))
    def replace(self,before,after):
        _typed(before,Approval); _typed(after,Approval)
        if self.get(before.id)!=before or replace(after,consumed_at=before.consumed_at,revoked=before.revoked)!=before or (before.revoked and not after.revoked) or (before.consumed_at is not None and before.consumed_at!=after.consumed_at) or (after.revoked and before.consumed_at!=after.consumed_at):
            raise RevisionConflict('Approval changed or invalid transition')
        self.run('UPDATE approvals SET body=? WHERE id=?',(encode(after),str(before.id)))

class _Budgets(_Repo):
    def get(self,task): return decode(self.one('SELECT body FROM budgets WHERE task=?',(_id(task,TaskId),))[0],Budget)
    def _ledger(self,task,before,after,kind,request=None):
        self.run('INSERT INTO budget_ledger(task,request,before_body,after_body,kind) VALUES(?,?,?,?,?)',(str(task),request,encode(before) if before is not None else None,encode(after),kind))
    def add(self,task,budget):
        _typed(budget,Budget)
        if budget.spent or budget.reserved or budget.uncertain: raise RevisionConflict('Initial budget required')
        self.insert('INSERT INTO budgets VALUES(?,?)',(_id(task,TaskId),encode(budget)))
        self._ledger(task,None,budget,'initial')
    def save(self,task,before,after):
        _typed(before,Budget); _typed(after,Budget)
        if self.get(task)!=before: raise RevisionConflict('Budget changed')
        if not before.uncertain and after==before.mark_unknown(): kind='unknown'
        elif not before.uncertain and after.reserved>before.reserved and before.reserve(after.reserved-before.reserved)==after: kind='reserve'
        elif not before.uncertain and before.reserved>after.reserved and after.spent>=before.spent and before.settle(before.reserved-after.reserved,after.spent-before.spent)==after: kind='settle'
        else: raise RevisionConflict('Invalid budget transition')
        request,amount=self.one("SELECT id,amount FROM model_requests WHERE task=? AND phase='open'",(str(task),))
        if (kind=='reserve' and (before.reserved or after.reserved!=amount)) or (kind!='reserve' and (before.reserved!=amount or (kind=='settle' and after.reserved))):
            raise RevisionConflict('Reservation binding mismatch')
        if kind!='reserve':
            self.run('UPDATE model_requests SET phase=? WHERE id=?',('settled' if kind=='settle' else 'unknown',request))
        self.run('UPDATE budgets SET body=? WHERE task=?',(encode(after),str(task)))
        self._ledger(task,before,after,kind,request)
    def history(self,task):
        return tuple((kind,decode(b,Budget) if b else None,decode(a,Budget)) for kind,b,a in self.run('SELECT kind,before_body,after_body FROM budget_ledger WHERE task=? ORDER BY seq',(_id(task,TaskId),)))

class _Requests(_Repo):
    def claim(self,request,task=None,reservation=None):
        key=_id(task,TaskId)
        if type(reservation) is not int or reservation<=0 or self.uow.budgets.get(task).reserved or self.uow.budgets.get(task).uncertain:
            raise RevisionConflict('Model request needs available task budget')
        self.insert('INSERT INTO model_requests(id,task,amount) VALUES(?,?,?)',(_id(request,ActionId),key,reservation))
    def get(self,request): return self.one('SELECT dispatched,phase FROM model_requests WHERE id=?',(_id(request,ActionId),))==(0,'open')
    def assert_binding(self,request,task,reservation):
        if self.one('SELECT task,amount,phase FROM model_requests WHERE id=?',(_id(request,ActionId),))!=(_id(task,TaskId),reservation,'open'):
            raise RevisionConflict('Model request binding mismatch')
    def claim_dispatch(self,request):
        if not self.get(request): raise RevisionConflict('Model request already dispatched')
        task,amount=self.one('SELECT task,amount FROM model_requests WHERE id=?',(str(request),))
        from uuid import UUID
        task=self.uow.tasks.get(TaskId(UUID(task)))
        self.uow.require_project_guard(task.project_id)
        if self.uow.budgets.get(task.id).reserved!=amount:
            raise LeaseConflict('Model dispatch requires matching reservation')
        self.run('UPDATE model_requests SET dispatched=1 WHERE id=?',(str(request),))

class _Intents(_Repo):
    def add(self,task,intent):
        _typed(intent,ExecutionIntent); current=self.uow.tasks.get(task)
        if not any(a.id==intent.action_id and a.digest==intent.action_digest for a in current.ready_actions()): raise RevisionConflict('Intent not ready')
        self.insert('INSERT INTO intents VALUES(?,?,?)',(str(task),str(intent.action_id),encode(intent)))
    def get(self,task,action):
        obj=decode(self.one('SELECT body FROM intents WHERE task=? AND action=?',(_id(task,TaskId),_id(action,ActionId)))[0],ExecutionIntent)
        if obj.action_id!=action: raise PersistenceError('Intent binding mismatch')
        return obj
    def claim_dispatch(self,task,intent):
        _typed(intent,ExecutionIntent)
        if self.get(task,intent.action_id)!=intent or self.uow.tasks.get(task).intent!=intent: raise RevisionConflict('Intent mismatch')
        project=self.uow.tasks.get(task).project_id
        self.uow.require_project_guard(project)
        self.insert('INSERT INTO dispatch_claims VALUES(?,?,?)',(str(intent.action_id),str(task),encode(intent)))
    def record_observed(self,task,intent,result):
        _typed(intent,ExecutionIntent); _typed(result,ExecutionResult)
        project=self.uow.tasks.get(task).project_id
        self.uow.require_project_guard(project)
        row=self.one('SELECT task,body FROM dispatch_claims WHERE action=?',(str(intent.action_id),))
        if row!=(str(task),encode(intent)) or result.action_id!=intent.action_id or result.outcome is Outcome.UNKNOWN or result.evidence is None:
            raise RevisionConflict('Observation binding mismatch')
        self.insert('INSERT INTO execution_observations VALUES(?,?)',(str(result.action_id),encode(result)))
    def observed(self,intent):
        _typed(intent,ExecutionIntent)
        row=self.run('SELECT c.body,o.body FROM dispatch_claims c JOIN execution_observations o USING(action) WHERE c.action=?',(str(intent.action_id),)).fetchone()
        if row is None or row[0]!=encode(intent): return None
        result=decode(row[1],ExecutionResult)
        if result.action_id!=intent.action_id or result.outcome is Outcome.UNKNOWN or result.evidence is None: raise PersistenceError('Observation invalid')
        return result

class _Memory(_Repo):
    def append(self,entry):
        _typed(entry,MemoryEntry)
        if entry.revision!=len(self.query(entry.project_id))+1: raise RevisionConflict('Memory revision conflict')
        self.insert('INSERT INTO memory VALUES(?,?,?)',(str(entry.project_id),entry.revision,encode(entry)))
    def query(self,project):
        rows=self.run('SELECT revision,body FROM memory WHERE project=? ORDER BY revision',(_id(project,ProjectId),))
        out=[]
        for rev,raw in rows:
            entry=decode(raw,MemoryEntry)
            if entry.project_id!=project or entry.revision!=rev or rev!=len(out)+1: raise PersistenceError('Memory binding mismatch')
            out.append(entry)
        return tuple(out)
    def put_content(self,entry,content):
        """Trusted offline ingestion only. No raw text route in the public gateway."""
        from sofia.application.security.context import require_safe_context
        _typed(entry,MemoryEntry); require_safe_context(content)
        rows=self.query(entry.project_id)
        if entry.revision>len(rows) or rows[entry.revision-1]!=entry or Digest.of(content)!=entry.content_digest:
            raise RevisionConflict('Memory content binding mismatch')
        self.insert('INSERT INTO memory_content VALUES(?,?,?)',(str(entry.project_id),entry.revision,content))
    def get_content(self,entry):
        from sofia.application.security.context import require_safe_context
        _typed(entry,MemoryEntry); rows=self.query(entry.project_id)
        if entry.revision>len(rows) or rows[entry.revision-1]!=entry: raise NotFound('Memory entry not found')
        raw=self.one('SELECT content FROM memory_content WHERE project=? AND revision=?',(str(entry.project_id),entry.revision))[0]
        if type(raw) is not bytes or Digest.of(raw)!=entry.content_digest: raise PersistenceError('Memory content integrity mismatch')
        require_safe_context(raw)
        return raw

class _Audit(_Repo):
    def append(self,event):
        _typed(event,AuditEvent)
        task=self.uow.tasks.get(event.task)
        if task.project_id!=event.scope.project or task.revision!=event.revision: raise RevisionConflict('Audit scope or revision mismatch')
        self.run('INSERT INTO audit(task,body) VALUES(?,?)',(str(task.id),encode(event)))
    def all(self):
        out=[]
        for task,raw in self.run('SELECT task,body FROM audit ORDER BY seq'):
            event=decode(raw,AuditEvent)
            if str(event.task)!=task: raise PersistenceError('Audit binding mismatch')
            out.append(event)
        return tuple(out)

class _SecurityAudit(_Repo):
    def append(self,event):
        _typed(event,SecurityEvent)
        # Gateway events are emitted outside application transactions.
        with self.uow.transaction(): self.run('INSERT INTO security_audit(body) VALUES(?)',(encode(event),))
    def all(self): return tuple(decode(r[0],SecurityEvent) for r in self.run('SELECT body FROM security_audit ORDER BY seq'))

class SQLiteUnitOfWork:
    def __init__(self,directory):
        self.directory=_private_dir(directory); self.path=self.directory/'state.sqlite3'; self._local=local()
        os.close(_file(self.path))
        conn=self._connect()
        try:
            migrate(conn)
            self.quarantined=bool(conn.execute('SELECT 1 FROM restore_quarantine').fetchone()) or (self.directory/'inspection-only').exists()
        except sqlite3.Error: raise PersistenceError('Database migration failed') from None
        finally: conn.close()
        for name,cls in (('projects',_Projects),('policies',_Policies),('tasks',_Tasks),('approvals',_Approvals),('budgets',_Budgets),('model_requests',_Requests),('intents',_Intents),('memory',_Memory),('audit',_Audit),('security_audit',_SecurityAudit)):
            setattr(self,name,cls(self))
    def _connect(self):
        try:
            _private_dir(self.directory)
            os.close(_file(self.path,create=False))
            conn=sqlite3.connect(self.path.as_uri()+'?mode=rw',uri=True,isolation_level=None,timeout=1)
            conn.execute('PRAGMA foreign_keys=ON'); conn.execute('PRAGMA trusted_schema=OFF')
            if conn.execute('PRAGMA journal_mode=DELETE').fetchone()[0]!='delete': raise PersistenceError('Unsafe journal mode')
            conn.execute('PRAGMA synchronous=FULL')
            return conn
        except (sqlite3.Error,PersistenceError,OSError):
            if 'conn' in locals(): conn.close()
            raise PersistenceError('Database unavailable') from None
    @property
    def in_transaction(self): return getattr(self._local,'conn',None) is not None
    def require_transaction(self):
        if not self.in_transaction: raise PersistenceError('Transaction required')
    def _run(self,sql,args):
        self.require_transaction(); return self._local.conn.execute(sql,args)
    @contextmanager
    def transaction(self):
        if self.in_transaction: raise PersistenceError('Nested transaction not supported')
        conn=self._connect()
        try:
            # Check quarantine on each connection; a backup may never act as live state.
            conn.execute('BEGIN IMMEDIATE')
            if self.quarantined or (self.directory/'inspection-only').exists() or conn.execute('SELECT 1 FROM restore_quarantine').fetchone():
                conn.execute('PRAGMA query_only=ON')
            self._local.conn=conn
            yield
            conn.commit()
        except BaseException as exc:
            conn.rollback()
            if isinstance(exc,(sqlite3.Error,OverflowError)): raise PersistenceError('Database transaction failed') from None
            raise
        finally:
            self._local.conn=None; conn.close()
    @contextmanager
    def project_guard(self,project):
        key=_id(project,ProjectId)
        if self.quarantined: raise PersistenceError('Backup is inspection-only')
        if self.in_transaction or getattr(self._local,'guard',None) is not None: raise PersistenceError('Acquire one project guard before transaction')
        fd=_file(self.directory/('project-'+key+'.lock'))
        try:
            try: fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError: raise LeaseConflict('Project operation in progress') from None
            with self.transaction():
                self.projects.get(project)
                self._run('INSERT INTO project_fences VALUES(?,1) ON CONFLICT(project) DO UPDATE SET token=token+1',(key,))
                token=self._run('SELECT token FROM project_fences WHERE project=?',(key,)).fetchone()[0]
            self._local.guard=(project,token,os.getpid())
            yield token
        finally:
            self._local.guard=None; os.close(fd)
    def require_project_guard(self,project):
        """Check local ownership and monotonic fencing token in the current transaction."""
        self.require_transaction()
        guard=getattr(self._local,'guard',None)
        if guard is None or guard[0]!=project or guard[2]!=os.getpid():
            raise LeaseConflict('Project guard required')
        row=self._run('SELECT token FROM project_fences WHERE project=?',(_id(project,ProjectId),)).fetchone()
        if row!=(guard[1],): raise LeaseConflict('Project fence is stale')
        return guard[1]
    def register(self,project,policies):
        """Trusted offline registration; no policy update or external route."""
        with self.transaction():
            self.projects.add(project)
            for policy in policies:
                if policy.project_id!=project.id: raise RevisionConflict('Policy scope mismatch')
                self.policies.add(policy)
    def events(self):
        with self.transaction(): return self.audit.all()
    def recover_project(self,project):
        """Explicit restart scan. Preserve unresolved intents, mark reservations unknown.
        Never dispatch, fabricate results, release reservations or reset claims.
        """
        from uuid import UUID
        with self.project_guard(project),self.transaction():
            rows=self._run('SELECT id FROM tasks WHERE project=? ORDER BY id',(str(project),)).fetchall()
            pending=[]
            for (key,) in rows:
                task=self.tasks.get(TaskId(UUID(key))); budget=self.budgets.get(task.id)
                if budget.reserved and not budget.uncertain:
                    self.budgets.save(task.id,budget,budget.mark_unknown())
                    self._run('INSERT INTO recovery_log(task,kind,revision) VALUES(?,?,?)',(key,'budget_unknown',task.revision))
                if task.intent is not None or task.has_unknown:
                    pending.append(task.id)
                    self._run('INSERT INTO recovery_log(task,kind,revision) VALUES(?,?,?)',(key,'intent_pending',task.revision))
            return tuple(pending)
    def backup(self,destination):
        """Consistent SQLite copy into an existing private directory, no overwrite.
        Restore is offline only; never resume execution from an older snapshot.
        """
        if self.in_transaction or getattr(self._local,'guard',None) is not None: raise PersistenceError('Backup outside operation required')
        directory=_private_dir(destination)
        if any(directory.iterdir()): raise PersistenceError('Backup destination must be empty')
        # Persist an independent quarantine marker before copying any database bytes.
        fd=_file(directory/'inspection-only',exclusive=True)
        try: os.fsync(fd)
        finally: os.close(fd)
        fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)
        dest=directory/'state.sqlite3'
        os.close(_file(dest,exclusive=True))
        try:
            src=self._connect()
            try:
                dst=sqlite3.connect(dest,isolation_level=None)
                try:
                    src.backup(dst,pages=128); dst.execute('PRAGMA synchronous=FULL')
                    dst.execute('INSERT OR IGNORE INTO restore_quarantine VALUES(1)')
                    if dst.execute('PRAGMA integrity_check').fetchall()!=[('ok',)]: raise PersistenceError('Backup integrity failed')
                finally: dst.close()
            finally: src.close()
        except BaseException as exc:
            dest.unlink(missing_ok=True)
            if isinstance(exc,(sqlite3.Error,OverflowError)): raise PersistenceError('Backup failed') from None
            raise
        fd=_file(dest,create=False)
        try: os.fsync(fd)
        finally: os.close(fd)
        fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)
        return dest
    @classmethod
    def restore_for_inspection(cls,backup_directory,destination):
        """Recover a backup into a fresh private directory; persistent quarantine.
        No in-place overwrite and no reactivation of old authorization history.
        """
        source_dir=_private_dir(backup_directory)
        os.close(_file(source_dir/'state.sqlite3',create=False))
        source=cls(source_dir)
        if not source.quarantined: raise PersistenceError('Only quarantined backup may be restored')
        source.backup(destination)
        return cls(destination)
