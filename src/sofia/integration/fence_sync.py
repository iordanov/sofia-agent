"""Explicit, offline-only fence synchronization and independent UID approval.

No subprocess, live lease, model provider, or automatic retry. Worker-local
registration and physical staging are trusted provisioning operations. Only
an authenticated, separately configured approver UID can approve via RPC.
"""
from uuid import uuid4
import os
import time
from sofia.domain import Digest, ProjectId
from sofia.adapters.outbound.development.manifest import canonical
from sofia.adapters.outbound.storage import SQLiteUnitOfWork
from .protocol import decode, fields, integer, ident, nonce, ProtocolError
from .job_contract import JobBinding, MAX_INT, bind_pending_job
from .job_ledger import AdmissionLedger, MAX_CLAIMS, MAX_PROJECTS
from .materialization import prepare_review, PhysicalReview
from .image_contract import prepare_image_review, validate_image_review, pin_images
from .job_ipc import check_receipt
from .rpc import call
from .config import absolute


def _digest(value):
    if type(value) is not str:
        raise ProtocolError('Digest required')
    return Digest(value).value


def _uid(value):
    return integer(value, 1, 2**31-1)


def fence_request(obj):
    fields(obj, ('epoch', 'project', 'fence', 'request_id'))
    ident(obj['epoch'], ProjectId); ident(obj['project'], ProjectId)
    integer(obj['fence'], 1, MAX_INT); nonce(obj['request_id'])
    return obj


def _record(body):
    return {**body, 'receipt': Digest.canonical(body).value}


def expected_ack(req):
    return _record({'protocol': 1, 'status': 'FENCE_SYNCED_OFFLINE',
                    **fence_request(req), 'execution_enabled': False})


def check_ack(data, req):
    expected = expected_ack(req)
    if type(data) is not dict or canonical(data) != canonical(expected):
        raise ProtocolError('Fence acknowledgement mismatch')
    return expected


def _decode_exact(raw):
    data = decode(raw)
    if canonical(data) != raw:
        raise ProtocolError('Noncanonical persisted record')
    return data


def _proposal_digest(job, review, ack):
    return Digest.canonical({'version': 1, 'job': job.digest.value,
        'physical_review': Digest.of(review).value, 'fence_ack': ack['receipt'],
        'execution_enabled': False}).value


def _approved_record(project, token, human_uid, digest, at):
    return _record({'protocol':1, 'status':'APPROVED_OFFLINE', 'project':project,
                    'fence':token, 'human_uid':human_uid, 'proposal':digest,
                    'approved':at, 'execution_enabled':False})


def _current_ack(ledger, c, project, token):
    current = ledger._current(c, project)
    row = c.execute('SELECT request_id,record FROM sync_acks WHERE project=? AND token=?', (project, token)).fetchone()
    if current is None or current[0] != token or row is None:
        raise ProtocolError('Current synchronized fence required')
    return check_ack(_decode_exact(row[1]), {'epoch':ledger.epoch, 'project':project,
                                            'fence':token, 'request_id':row[0]})


def _read_proposal(ledger, c, project, token):
    ack = _current_ack(ledger, c, project, token)
    row = c.execute('SELECT job,review,digest FROM sync_proposals WHERE project=? AND token=?',(project,token)).fetchone()
    if row is None:
        raise ProtocolError('No staged proposal')
    job = JobBinding(row[0]); review = _decode_exact(row[1]); o = job.data
    digest = _proposal_digest(job, row[1], ack)
    if (o['project'] != project or o['fence'] != token or o['epoch'] != ledger.epoch or
            review.get('job') != job.digest.value or review.get('execution_enabled') is not False or
            row[2] != digest):
        raise ProtocolError('Proposal binding mismatch')
    validate_image_review(review, ledger._image_required(c,project))
    return job, review, row[1], digest, ack


def verify_current_approval(ledger, c, job):
    """Called in the same worker transaction that records the admission claim."""
    o = job.data
    stored, review, raw, digest, _ = _read_proposal(ledger,c,o['project'],o['fence'])
    row = c.execute('SELECT human_uid,digest,approved,record FROM sync_approvals WHERE project=? AND token=?',(o['project'],o['fence'])).fetchone()
    human = c.execute('SELECT human_uid FROM sync_projects WHERE project=?',(o['project'],)).fetchone()
    if (stored != job or row is None or human is None or row[:2] != (human[0],digest) or
            not 0 < row[2] <= int(time.time()) < o['expires'] or
            canonical(_decode_exact(row[3])) != canonical(_approved_record(o['project'],o['fence'],row[0],digest,row[2])) or
            c.execute('SELECT digest,record FROM physical_reviews WHERE action=?',(o['action'],)).fetchone() != (Digest.of(raw).value,raw)):
        raise ProtocolError('Current independent approval required')
    return _decode_exact(row[3])


def check_synced_receipt(record,job,expected_fence=None):
    """Strictly bind historical admission to its original fence and human ACK."""
    fields(record,('protocol','status','job','epoch','fence','fence_ack','approval_ack',
                   'physical_review','admission','execution_enabled','receipt'))
    o=job.data; ack=record['fence_ack']; approval=record['approval_ack']; admission=record['admission']
    fields(ack,('protocol','status','epoch','project','fence','request_id','execution_enabled','receipt'))
    check_ack(ack,{'epoch':o['epoch'],'project':o['project'],'fence':o['fence'],'request_id':ack['request_id']})
    if expected_fence is not None and canonical(ack)!=canonical(expected_fence):
        raise ProtocolError('Admission fence mismatch')
    fields(approval,('protocol','status','project','fence','human_uid','proposal','approved','execution_enabled','receipt'))
    human=_uid(approval['human_uid']); at=integer(approval['approved'],1,MAX_INT)
    physical=_digest(record['physical_review'])
    proposal=Digest.canonical({'version':1,'job':job.digest.value,'physical_review':physical,
        'fence_ack':ack['receipt'],'execution_enabled':False}).value
    if canonical(approval)!=canonical(_approved_record(o['project'],o['fence'],human,proposal,at)):
        raise ProtocolError('Human approval binding mismatch')
    check_receipt(admission,job)
    if not at<=admission['admitted']<o['expires']:
        raise ProtocolError('Approval/admission time mismatch')
    expected=_record({'protocol':1,'status':'ADMITTED_SYNCED_OFFLINE','job':job.digest.value,
        'epoch':o['epoch'],'fence':o['fence'],'fence_ack':ack,'approval_ack':approval,
        'physical_review':physical,'admission':admission,'execution_enabled':False})
    if canonical(record)!=canonical(expected):
        raise ProtocolError('Synchronized receipt mismatch')
    return expected


def persist_synced_receipt(ledger,c,job,admission):
    """Internal worker transaction; claim and combined evidence commit together."""
    o=job.data; _,_,review,digest,ack=_read_proposal(ledger,c,o['project'],o['fence'])
    approval=verify_current_approval(ledger,c,job)
    record=_record({'protocol':1,'status':'ADMITTED_SYNCED_OFFLINE','job':job.digest.value,
        'epoch':o['epoch'],'fence':o['fence'],'fence_ack':ack,'approval_ack':approval,
        'physical_review':Digest.of(review).value,'admission':admission,'execution_enabled':False})
    check_synced_receipt(record,job,ack)
    raw=canonical(record)
    c.execute('INSERT INTO sync_receipts VALUES(?,?,?)',(o['action'],Digest.of(raw).value,raw))
    return record


class WorkerFenceService:
    """Trusted worker-local adapter, not exposed to arbitrary Python callers."""
    def __init__(self, ledger):
        if type(ledger) is not AdmissionLedger:
            raise ProtocolError('Worker ledger required')
        self.ledger = ledger

    def register_project(self, project, human_uid, *, require_images=False):
        """One-way local opt-in. Existing legacy grants lose admission authority."""
        l = self.ledger
        ident(project,ProjectId); _uid(human_uid)
        if type(require_images) is not bool or human_uid in (l.agent_uid,l.worker_uid):
            raise ProtocolError('Independent human identity required')
        with l._transaction() as c:
            if c.execute('SELECT count(*) FROM sync_projects').fetchone()[0] >= MAX_PROJECTS:
                raise ProtocolError('Project quota reached')
            c.execute('INSERT INTO sync_projects VALUES(?,?)',(project,human_uid))
            if require_images:
                c.execute('INSERT INTO image_projects VALUES(?)',(project,))
            c.execute('UPDATE fences SET job=NULL WHERE project=?',(project,))

    def human_uid(self, project):
        ident(project,ProjectId)
        with self.ledger._transaction() as c:
            row=c.execute('SELECT human_uid FROM sync_projects WHERE project=?',(project,)).fetchone()
            if row is None:
                raise ProtocolError('Unknown synchronized project')
            return row[0]

    def is_human(self, uid):
        with self.ledger._transaction() as c:
            return c.execute('SELECT 1 FROM sync_projects WHERE human_uid=? LIMIT 1',(uid,)).fetchone() is not None

    def synchronize(self, req):
        """Monotonic revoke-and-sync. Retry only exact current request; no new grant."""
        l=self.ledger; req=fence_request(req); p,t=req['project'],req['fence']
        if req['epoch']!=l.epoch:
            raise ProtocolError('Wrong worker epoch')
        with l._transaction() as c:
            if not l._managed(c,p):
                raise ProtocolError('Project not registered')
            current=l._current(c,p)
            if current is not None and current[0]==t:
                return check_ack(_current_ack(l,c,p,t),req)
            if current is not None and current[0]>t:
                raise ProtocolError('Stale synchronization')
            if c.execute('SELECT count(*) FROM sync_acks').fetchone()[0]>=MAX_CLAIMS:
                raise ProtocolError('Synchronization quota reached')
            ack=expected_ack(req)
            l._advance(c,p,t,None)
            c.execute('INSERT INTO sync_acks VALUES(?,?,?,?)',(p,t,req['request_id'],canonical(ack)))
            return ack

    def stage_physical(self, job, snapshot_bytes, snapshot, rootfs, launchers, toolchain, sandbox, config, *, images=None):
        """Worker-local staging recomputes physical evidence; never a grant."""
        l=self.ledger
        args=(job,snapshot_bytes,snapshot,rootfs,launchers,toolchain,sandbox,config)
        review=prepare_review(*args) if images is None else prepare_image_review(images,*args)
        # Enforce the worker identity as in the v0.11.2 physical ledger.
        if (config.agent_uid!=l.agent_uid or config.worker_uid!=l.worker_uid or config.worker_gid!=os.getegid()):
            raise ProtocolError('Physical review identity mismatch')
        o=job.data; p,t=o['project'],o['fence']
        if o['epoch']!=l.epoch:
            raise ProtocolError('Wrong worker epoch')
        with l._transaction() as c:
            l._check_time(o)
            ack=_current_ack(l,c,p,t)
            validate_image_review(_decode_exact(review.raw),l._image_required(c,p))
            if l._current(c,p)!=(t,None):
                raise ProtocolError('Fence already granted')
            digest=_proposal_digest(job,review.raw,ack)
            prior=c.execute('SELECT job,review,digest FROM sync_proposals WHERE project=? AND token=?',(p,t)).fetchone()
            if prior is not None:
                if prior!=(job.raw,review.raw,digest):
                    raise ProtocolError('Proposal cannot be replaced')
                return digest
            c.execute('INSERT INTO sync_proposals VALUES(?,?,?,?,?)',(p,t,job.raw,review.raw,digest))
            return digest

    def review(self, project, token, peer_uid):
        """Authenticated operator can inspect all bound job and review fields."""
        l=self.ledger; ident(project,ProjectId); integer(token,1,MAX_INT); _uid(peer_uid)
        with l._transaction() as c:
            if c.execute('SELECT human_uid FROM sync_projects WHERE project=?',(project,)).fetchone()!=(peer_uid,):
                raise ProtocolError('Independent approver required')
            j,r,_,digest,ack=_read_proposal(l,c,project,token)
            l._check_time(j.data)
            return {'job':j.data,'physical_review':r,'proposal':digest,'fence_ack':ack,'execution_enabled':False}

    def approve(self, project, token, digest, peer_uid):
        """Create grant + physical evidence + human ACK atomically for exact proposal."""
        l=self.ledger; ident(project,ProjectId); integer(token,1,MAX_INT); _uid(peer_uid); _digest(digest)
        with l._transaction() as c:
            if c.execute('SELECT human_uid FROM sync_projects WHERE project=?',(project,)).fetchone()!=(peer_uid,):
                raise ProtocolError('Independent approver required')
            job,_,raw,expected,_=_read_proposal(l,c,project,token)
            o=job.data; now=l._check_time(o)
            if digest!=expected:
                raise ProtocolError('Exact proposal digest required')
            if l._current(c,project)==(token,job.digest.value):
                # Explicit same-digest recovery, never a new grant.
                return verify_current_approval(l,c,job)
            if l._current(c,project)!=(token,None):
                raise ProtocolError('Fence not available')
            if c.execute('SELECT count(*) FROM grants').fetchone()[0]>=MAX_CLAIMS:
                raise ProtocolError('Grant quota reached')
            c.execute('INSERT INTO grants VALUES(?,?,?,?,?)',(o['action'],project,token,job.digest.value,o['approval']))
            c.execute('INSERT INTO physical_reviews VALUES(?,?,?)',(o['action'],Digest.of(raw).value,raw))
            record=_approved_record(project,token,peer_uid,digest,now)
            c.execute('INSERT INTO sync_approvals VALUES(?,?,?,?,?,?)',(project,token,peer_uid,digest,now,canonical(record)))
            c.execute('UPDATE fences SET job=? WHERE project=? AND token=?',(job.digest.value,project,token))
            return record

    def pin_approved_images(self, images, job, snapshot_bytes, snapshot, rootfs, launchers, toolchain, sandbox, config):
        """Check current registered review and return read-only sealed FDs.

        Local trusted interface, not RPC. A pin is historical once the fence
        changes, and never authorizes a mount or execution.
        """
        l=self.ledger; o=job.data
        review=prepare_image_review(images,job,snapshot_bytes,snapshot,rootfs,launchers,toolchain,sandbox,config)
        if (config.agent_uid!=l.agent_uid or config.worker_uid!=l.worker_uid or
                config.worker_gid!=os.getegid() or o['epoch']!=l.epoch):
            raise ProtocolError('Image review identity mismatch')
        pins=None
        try:
            with l._transaction() as c:
                l._check_time(o)
                if (not l._image_required(c,o['project']) or l._current(c,o['project'])!=(o['fence'],job.digest.value)):
                    raise ProtocolError('Current approved image fence required')
                verify_current_approval(l,c,job)
                if c.execute('SELECT digest,record FROM physical_reviews WHERE action=?',(o['action'],)).fetchone()!=(review.digest.value,review.raw):
                    raise ProtocolError('Exact image review not approved')
                pins=pin_images(review,images,snapshot,rootfs,launchers)
            result,pins=pins,None
            return result
        finally:
            if pins is not None:
                pins.close()

    def admit(self, job):
        return self.ledger._admit(job,synchronized=True)

    def inspect(self, job):
        # Historical evidence only; never current authority.
        if type(job) is not JobBinding or job.data['epoch']!=self.ledger.epoch:
            raise ProtocolError('Invalid historical job')
        o=job.data
        with self.ledger._transaction() as c:
            if not self.ledger._managed(c,o['project']):
                raise ProtocolError('Project not synchronized')
            row=c.execute('SELECT digest,record FROM sync_receipts WHERE action=?',(o['action'],)).fetchone()
            if row is None or Digest.of(row[1]).value!=row[0]:
                raise ProtocolError('Synchronized receipt unavailable')
            return check_synced_receipt(_decode_exact(row[1]),job)


def _rpc(path, worker_uid, operation, args):
    req={'version':1,'nonce':uuid4().hex,'operation':operation,'args':args}
    result=call(path,worker_uid,req)
    if not result['ok']:
        raise ProtocolError('Worker request rejected')
    return result['data']


class FenceCoordinator:
    """Agent-side durable outbox. Call inside the actual SQLite project guard.

    A new guard increments the local fence. On process loss, obtain a NEW
    guard and synchronize it; an old pending or ACK is historical only.
    No synchronization I/O runs inside a DB transaction. No automatic retry.
    """
    def __init__(self, uow, path, worker_uid, epoch):
        if (type(uow) is not SQLiteUnitOfWork or os.getuid()!=os.geteuid() or
                os.geteuid()==0 or _uid(worker_uid)==os.geteuid()):
            raise ProtocolError('Distinct nonroot agent required')
        ident(epoch,ProjectId)
        self.uow=uow; self.path=absolute(str(path)); self.worker_uid=worker_uid; self.epoch=epoch

    def _record_request(self, project):
        u=self.uow
        with u.transaction():
            token=u.require_project_guard(project); key=str(project)
            binding=u._run('SELECT DISTINCT epoch,worker_uid FROM fence_sync WHERE project=?',(key,)).fetchall()
            if binding and binding!=[(self.epoch,self.worker_uid)]:
                raise ProtocolError('Worker binding changed')
            row=u._run('SELECT request_id,ack FROM fence_sync WHERE project=? AND token=?',(key,token)).fetchone()
            if row is None:
                if u._run('SELECT count(*) FROM fence_sync WHERE project=?',(key,)).fetchone()[0]>=MAX_CLAIMS:
                    raise ProtocolError('Agent synchronization quota reached')
                request_id=uuid4().hex
                u._run('INSERT INTO fence_sync VALUES(?,?,?,?,?,NULL)',(key,token,self.epoch,self.worker_uid,request_id))
            else:
                request_id=row[0]
            req=fence_request({'epoch':self.epoch,'project':key,'fence':token,'request_id':request_id})
            if row is not None and row[1] is not None:
                check_ack(_decode_exact(row[1]),req)
            return req

    def synchronize(self, project):
        """Persist pending before I/O, then verify and persist exact worker ACK."""
        req=self._record_request(project)
        ack=check_ack(_rpc(self.path,self.worker_uid,'sync_fence_offline',req),req)
        u=self.uow
        with u.transaction():
            token=u.require_project_guard(project)
            if token!=req['fence']:
                raise ProtocolError('Local fence changed')
            row=u._run('SELECT epoch,worker_uid,request_id,ack FROM fence_sync WHERE project=? AND token=?',(str(project),token)).fetchone()
            if row is None or row[:3]!=(self.epoch,self.worker_uid,req['request_id']) or row[3] not in (None,canonical(ack)):
                raise ProtocolError('Pending synchronization changed')
            u._run('UPDATE fence_sync SET ack=? WHERE project=? AND token=?',(canonical(ack),str(project),token))
        return ack

    def current_ack(self, project):
        """Local evidence only; caller must also refresh worker before admission."""
        u=self.uow
        with u.transaction():
            token=u.require_project_guard(project)
            row=u._run('SELECT epoch,worker_uid,request_id,ack FROM fence_sync WHERE project=? AND token=?',(str(project),token)).fetchone()
            if row is None or row[:2]!=(self.epoch,self.worker_uid) or row[3] is None:
                raise ProtocolError('No current confirmed fence')
            return check_ack(_decode_exact(row[3]),{'epoch':self.epoch,'project':str(project),'fence':token,'request_id':row[2]})

    def admit(self, job, workspace, spec, toolchain):
        """Offline receipt only; rebind committed intent + policy + exact snapshot.

        The caller must keep the actual project guard throughout. This is not
        a runner and never reports an execution outcome.
        """
        if type(job) is not JobBinding or job.data['epoch']!=self.epoch:
            raise ProtocolError('Invalid job epoch')
        if getattr(workspace,'uow',None) is not self.uow:
            raise ProtocolError('Wrong agent store')
        if bind_pending_job(workspace,spec,self.epoch,toolchain)[0]!=job:
            raise ProtocolError('Pending intent binding mismatch')
        o=job.data; project=ident(o['project'],ProjectId)
        ack=self.current_ack(project)
        if ack['fence']!=o['fence']:
            raise ProtocolError('Stale job')
        if self.synchronize(project)!=ack:
            raise ProtocolError('Fence acknowledgement changed')
        if bind_pending_job(workspace,spec,self.epoch,toolchain)[0]!=job:
            raise ProtocolError('Pending intent binding changed')
        # Durable dispatch claim and pending receipt before sending, sharing
        # the ordinary intent's uniqueness constraint with all other adapters.
        u=self.uow
        with u.transaction():
            if u.require_project_guard(project)!=o['fence']:
                raise ProtocolError('Local fence changed')
            workspace.authorizer.verify_in_transaction(spec,claim=True)
            if workspace.check_pin(spec)!=(o['revision'],Digest(o['snapshot'])):
                raise ProtocolError('Workspace pin changed')
            u._run('INSERT INTO fence_admissions VALUES(?,?,?,?,NULL)',(o['action'],str(project),o['fence'],job.digest.value))
        result=self._check_receipt(_rpc(self.path,self.worker_uid,'admit_synced_offline',{'job':o}),job,ack)
        if self.current_ack(project)!=ack or bind_pending_job(workspace,spec,self.epoch,toolchain)[0]!=job:
            raise ProtocolError('Local authorization changed')
        return self._persist_receipt(job,result)

    def revoke(self, project):
        """Explicit new guard, higher fence, persistent ACK; no kill guarantee."""
        with self.uow.project_guard(project):
            return self.synchronize(project)

    def _admission_row(self, job):
        o=job.data; u=self.uow
        row=u._run('SELECT project,token,job,receipt FROM fence_admissions WHERE action=?',(o['action'],)).fetchone()
        if row is None or row[:3]!=(o['project'],o['fence'],job.digest.value):
            raise ProtocolError('Admission was not claimed by this agent')
        return row

    def _check_receipt(self,receipt,job,ack=None):
        record=check_synced_receipt(receipt,job,ack)
        if record['approval_ack']['human_uid'] in (os.geteuid(),self.worker_uid):
            raise ProtocolError('Independent human identity required')
        return record

    def _persist_receipt(self, job, receipt):
        raw=canonical(self._check_receipt(receipt,job)); u=self.uow
        with u.transaction():
            row=self._admission_row(job)
            if row[3] not in (None,raw):
                raise ProtocolError('Conflicting historical receipt')
            u._run('UPDATE fence_admissions SET receipt=? WHERE action=?',(raw,job.data['action']))
        return receipt

    def historical_receipt(self, job):
        """Explicit lookup after reply loss; no resend and no authority."""
        if type(job) is not JobBinding or job.data['epoch']!=self.epoch:
            raise ProtocolError('Invalid historical job')
        o=job.data; project=ident(o['project'],ProjectId)
        with self.uow.transaction():
            row=self.uow._run('SELECT epoch,worker_uid,request_id,ack FROM fence_sync WHERE project=? AND token=?',
                (str(project),o['fence'])).fetchone()
            if row is None or row[:2]!=(self.epoch,self.worker_uid) or row[3] is None:
                raise ProtocolError('Historical synchronization not recorded')
            ack=check_ack(_decode_exact(row[3]),{'epoch':self.epoch,'project':str(project),
                      'fence':o['fence'],'request_id':row[2]})
            previous=self._admission_row(job)[3]
            if previous is not None:
                return self._check_receipt(_decode_exact(previous),job,ack)
        observed=self._check_receipt(_rpc(self.path,self.worker_uid,'inspect_synced_offline',{'job':o}),job,ack)
        return self._persist_receipt(job,observed)
