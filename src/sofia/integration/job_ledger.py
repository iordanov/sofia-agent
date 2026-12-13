"""Separate worker-owned SQLite admission ledger. No execution or live restore.

Local provisioner is trusted. The agent socket can revoke an existing
fence, but never provision a grant. The persisted fence is authoritative for admission, not a
lease over a running sandbox. Never delete or roll back this ledger.
"""
from contextlib import contextmanager
import os
import sqlite3
import time
from pathlib import Path
from sofia.domain import Digest, ProjectId
from sofia.adapters.outbound.storage.sqlite import _private_dir, _file
from .config import trusted_ancestors, absolute
from .protocol import integer, ident, ProtocolError
from .job_contract import JobBinding, verify_inputs, MAX_INT

APP_ID=0x534F4A42
MAX_PROJECTS=64
MAX_CLAIMS=4096
MAX_TTL=900


class AdmissionLedger:
    def __init__(self, directory, agent_uid, epoch, *, initialize=False):
        self.worker_uid=os.geteuid()
        integer(self.worker_uid,1,2**31-1); integer(agent_uid,1,2**31-1)
        if os.getuid()!=self.worker_uid or agent_uid==self.worker_uid:
            raise ProtocolError('Distinct nonroot worker required')
        ident(epoch,ProjectId)
        self.agent_uid,self.epoch=agent_uid,epoch
        self.directory=_private_dir(absolute(str(directory)))
        trusted_ancestors(self.directory)
        self.path=self.directory/'admission.sqlite3'
        self.binding=Digest.canonical({'version':1,'agent':agent_uid,'worker':self.worker_uid,'epoch':epoch}).value
        if initialize is True:
            os.close(_file(self.path,exclusive=True))
            with self._transaction(check=False) as c:
                c.execute(f'PRAGMA application_id={APP_ID}'); c.execute('PRAGMA user_version=1')
                c.execute('CREATE TABLE binding(id INTEGER PRIMARY KEY CHECK(id=1), digest TEXT NOT NULL)')
                c.execute('INSERT INTO binding VALUES(1,?)',(self.binding,))
                c.execute('CREATE TABLE fences(project TEXT PRIMARY KEY, token INTEGER NOT NULL CHECK(token>0), job TEXT) WITHOUT ROWID')
                c.execute('CREATE TABLE grants(action TEXT PRIMARY KEY, project TEXT NOT NULL REFERENCES fences(project), token INTEGER NOT NULL, job TEXT NOT NULL UNIQUE, approval TEXT NOT NULL UNIQUE, UNIQUE(project,token)) WITHOUT ROWID')
                c.execute('CREATE TABLE claims(action TEXT PRIMARY KEY REFERENCES grants(action), project TEXT NOT NULL REFERENCES fences(project), token INTEGER NOT NULL, job TEXT NOT NULL UNIQUE, approval TEXT NOT NULL UNIQUE, admitted INTEGER NOT NULL, receipt TEXT NOT NULL, UNIQUE(project,token)) WITHOUT ROWID')
        elif initialize is not False:
            raise ProtocolError('Explicit initialization required')
        with self._transaction() as c:
            if c.execute('PRAGMA quick_check').fetchall()!=[('ok',)] or c.execute('PRAGMA foreign_key_check').fetchone():
                raise ProtocolError('Worker ledger integrity failure')

    @contextmanager
    def _transaction(self, *, check=True):
        if os.getuid()!=self.worker_uid or os.geteuid()!=self.worker_uid or self.worker_uid==0:
            raise ProtocolError('Wrong worker identity')
        _private_dir(self.directory); os.close(_file(self.path,create=False))
        c=sqlite3.connect(self.path.as_uri()+'?mode=rw',uri=True,isolation_level=None,timeout=1)
        try:
            c.execute('PRAGMA foreign_keys=ON'); c.execute('PRAGMA trusted_schema=OFF')
            if c.execute('PRAGMA journal_mode=DELETE').fetchone()!=('delete',):
                raise ProtocolError('Unsafe journal')
            c.execute('PRAGMA synchronous=FULL'); c.execute('BEGIN IMMEDIATE')
            if check and (c.execute('PRAGMA application_id').fetchone()!=(APP_ID,) or
                    c.execute('PRAGMA user_version').fetchone()!=(1,) or
                    c.execute('SELECT digest FROM binding WHERE id=1').fetchone()!=(self.binding,)):
                raise ProtocolError('Worker ledger binding mismatch')
            yield c
            c.commit()
        except BaseException:
            c.rollback(); raise
        finally:
            c.close()

    def _current(self, c, project):
        return c.execute('SELECT token,job FROM fences WHERE project=?',(project,)).fetchone()

    def _advance(self,c,project,token,digest):
        current=self._current(c,project)
        if current is not None and token<=current[0]:
            raise ProtocolError('Stale fence')
        if current is None and c.execute('SELECT count(*) FROM fences').fetchone()[0]>=MAX_PROJECTS:
            raise ProtocolError('Project quota reached')
        c.execute('INSERT INTO fences VALUES(?,?,?) ON CONFLICT(project) DO UPDATE SET token=excluded.token,job=excluded.job',(project,token,digest))

    def _check_time(self, obj):
        now=int(time.time())
        if not now<obj['expires']<=now+MAX_TTL:
            raise ProtocolError('Job expiry outside admission window')
        return now

    def provision(self, job, approved_digest, snapshot, toolchain, sandbox):
        """Trusted worker-local operator path only; no RPC route.

        approved_digest is the independently reviewed *whole* JobBinding, not
        a self-asserted approval or cryptographic human signature.
        """
        if type(job) is not JobBinding or type(approved_digest) is not Digest or approved_digest!=job.digest:
            raise ProtocolError('Whole-job approval required')
        verify_inputs(job,snapshot,toolchain,sandbox)
        o=job.data
        if o['epoch']!=self.epoch:
            raise ProtocolError('Worker epoch mismatch')
        with self._transaction() as c:
            self._check_time(o)
            if c.execute('SELECT 1 FROM grants WHERE action=? OR approval=?',(o['action'],o['approval'])).fetchone():
                raise ProtocolError('Action or approval already provisioned')
            if c.execute('SELECT count(*) FROM grants').fetchone()[0]>=MAX_CLAIMS:
                raise ProtocolError('Grant quota reached')
            self._advance(c,o['project'],o['fence'],job.digest.value)
            c.execute('INSERT INTO grants VALUES(?,?,?,?,?)',(o['action'],o['project'],o['fence'],job.digest.value,o['approval']))

    def invalidate(self, project, token, *, existing_only=False):
        """Advance and revoke without granting another job; remote calls cannot add projects."""
        ident(project,ProjectId); integer(token,1,MAX_INT)
        with self._transaction() as c:
            if existing_only and self._current(c,project) is None:
                raise ProtocolError('Unknown worker project')
            self._advance(c,project,token,None)
            return {'protocol':1,'status':'FENCE_REVOKED','epoch':self.epoch,'project':project,
                    'fence':token,'execution_enabled':False}

    def admit(self, job):
        if type(job) is not JobBinding:
            raise ProtocolError('Invalid job')
        o=job.data
        if o['epoch']!=self.epoch:
            raise ProtocolError('Worker epoch mismatch')
        with self._transaction() as c:
            now=self._check_time(o)
            if (self._current(c,o['project'])!=(o['fence'],job.digest.value) or
                    c.execute('SELECT project,token,job,approval FROM grants WHERE action=?',(o['action'],)).fetchone()!=(o['project'],o['fence'],job.digest.value,o['approval'])):
                raise ProtocolError('Fence or independent approval mismatch')
            if c.execute('SELECT count(*) FROM claims').fetchone()[0]>=MAX_CLAIMS:
                raise ProtocolError('Admission quota reached')
            receipt=Digest.canonical({'version':1,'epoch':self.epoch,'job':job.digest.value,
                'fence':o['fence'],'admitted':now,'execution_enabled':False}).value
            try:
                c.execute('INSERT INTO claims VALUES(?,?,?,?,?,?,?)',(o['action'],o['project'],o['fence'],job.digest.value,o['approval'],now,receipt))
            except sqlite3.IntegrityError:
                raise ProtocolError('Job already admitted') from None
            return {'protocol':1,'status':'ADMITTED_OFFLINE','job':job.digest.value,'fence':o['fence'],
                    'admitted':now,'receipt':receipt,'execution_enabled':False}

    def inspect(self, job):
        """Historical receipt only; never reinstates authority or executes."""
        if type(job) is not JobBinding or job.data['epoch']!=self.epoch:
            raise ProtocolError('Invalid receipt query')
        o=job.data
        with self._transaction() as c:
            row=c.execute('SELECT project,token,job,approval,admitted,receipt FROM claims WHERE action=?',(o['action'],)).fetchone()
            if row is None or row[:4]!=(o['project'],o['fence'],job.digest.value,o['approval']):
                raise ProtocolError('Receipt unavailable')
            return {'protocol':1,'status':'ADMITTED_OFFLINE','job':job.digest.value,'fence':o['fence'],
                    'admitted':row[4],'receipt':row[5],'execution_enabled':False}
