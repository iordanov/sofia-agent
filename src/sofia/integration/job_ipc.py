"""Experimental authenticated admission-only IPC; no production composition.

Neither this service nor the client calls SandboxWorker or an API. A receipt
is not an ExecutionResult. A lost reply must never trigger automatic retry.
"""
import os
from uuid import uuid4
from sofia.domain import Digest
from sofia.infrastructure.linux.peer import peer_credentials, unix_listener
from .config import absolute, trusted_ancestors
from .protocol import request, receive, send, reply, fields, integer, ProtocolError
from .rpc import call
from .job_contract import JobBinding, MAX_INT
from .job_ledger import AdmissionLedger


def handle_job(connection, ledger):
    try:
        if (type(ledger) is not AdmissionLedger or os.geteuid()!=ledger.worker_uid or
                os.getuid()!=ledger.worker_uid or ledger.worker_uid==0 or
                peer_credentials(connection).uid!=ledger.agent_uid):
            return
        req=request(receive(connection))
        if req['operation'] not in ('admit_offline','inspect_offline','revoke_fence_offline'):
            send(connection,reply(req,error='EXECUTION_DISABLED')); return
        try:
            if req['operation']=='revoke_fence_offline':
                args=fields(req['args'],('epoch','project','fence'))
                if args['epoch']!=ledger.epoch:
                    raise ProtocolError('Wrong epoch')
                data=ledger.invalidate(args['project'],args['fence'],existing_only=True)
            else:
                args=fields(req['args'],('job',))
                job=JobBinding.from_wire(args['job'])
                data=ledger.admit(job) if req['operation']=='admit_offline' else ledger.inspect(job)
            result=reply(req,data)
        except Exception:
            result=reply(req,error='JOB_REJECTED')
        send(connection,result)
    except (OSError,ValueError,RuntimeError):
        return


def serve_jobs(path, group, ledger):
    """Explicit test-VM-only listener; not started by standard CLI/systemd."""
    if type(ledger) is not AdmissionLedger or os.geteuid()!=ledger.worker_uid or os.getuid()!=ledger.worker_uid or ledger.worker_uid==0:
        raise ProtocolError('Invalid worker identity')
    path=absolute(str(path)); trusted_ancestors(path)
    with unix_listener(path,group) as listener:
        while True:
            connection,_=listener.accept()
            with connection:
                handle_job(connection,ledger)


def check_receipt(data,job):
    fields(data,('protocol','status','job','fence','admitted','receipt','execution_enabled'))
    integer(data['protocol'],1,1)
    integer(data['fence'],1,MAX_INT); integer(data['admitted'],1,MAX_INT)
    o=job.data
    expected=Digest.canonical({'version':1,'epoch':o['epoch'],'job':job.digest.value,
        'fence':o['fence'],'admitted':data['admitted'],'execution_enabled':False}).value
    if (data['status']!='ADMITTED_OFFLINE' or data['job']!=job.digest.value or
        data['fence']!=o['fence'] or data['execution_enabled'] is not False or
        data['admitted']>=o['expires'] or data['receipt']!=expected):
        raise ProtocolError('Receipt mismatch')
    return data


def _request_job(path,worker_uid,job,operation):
    integer(worker_uid,1,2**31-1)
    if os.geteuid()==0 or os.getuid()!=os.geteuid() or worker_uid==os.geteuid() or type(job) is not JobBinding:
        raise ProtocolError('Distinct nonroot agent required')
    req={'version':1,'nonce':uuid4().hex,'operation':operation,'args':{'job':job.data}}
    result=call(path,worker_uid,req)
    if not result['ok']:
        raise ProtocolError('Admission rejected')
    return check_receipt(result['data'],job)


def submit_offline(path,worker_uid,job):
    return _request_job(path,worker_uid,job,'admit_offline')


def inspect_offline(path,worker_uid,job):
    return _request_job(path,worker_uid,job,'inspect_offline')


def revoke_fence_offline(path,worker_uid,epoch,project,token):
    """Authenticated monotonic revocation, never a new grant."""
    from sofia.domain import ProjectId
    from .protocol import ident
    integer(worker_uid,1,2**31-1); integer(token,1,MAX_INT)
    ident(epoch,ProjectId); ident(project,ProjectId)
    if os.geteuid()==0 or os.getuid()!=os.geteuid() or worker_uid==os.geteuid():
        raise ProtocolError('Distinct nonroot agent required')
    args={'epoch':epoch,'project':project,'fence':token}
    req={'version':1,'nonce':uuid4().hex,'operation':'revoke_fence_offline','args':args}
    result=call(path,worker_uid,req)
    if not result['ok']:
        raise ProtocolError('Revocation rejected')
    data=fields(result['data'],('protocol','status','epoch','project','fence','execution_enabled'))
    integer(data['protocol'],1,1); integer(data['fence'],1,MAX_INT)
    if (data['status']!='FENCE_REVOKED' or data['epoch']!=epoch or data['project']!=project or
            data['fence']!=token or data['execution_enabled'] is not False):
        raise ProtocolError('Fence acknowledgement mismatch')
    return data
