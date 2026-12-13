"""Separate offline fence/approval socket; no commands or provisioning via IPC."""
import os
from sofia.infrastructure.linux.peer import peer_credentials, unix_listener
from .fence_sync import WorkerFenceService, _rpc, _uid, _proposal_digest, _approved_record, check_ack, _digest
from .job_contract import JobBinding, MAX_INT
from sofia.domain import ProjectId
from sofia.adapters.outbound.development.manifest import canonical
from .protocol import request, receive, send, reply, fields, integer, ident, ProtocolError
from .config import absolute, trusted_ancestors
from .image_contract import validate_image_review


def handle_fence(connection, service):
    try:
        if type(service) is not WorkerFenceService:
            return
        ledger=service.ledger
        if os.getuid()!=ledger.worker_uid or os.geteuid()!=ledger.worker_uid or ledger.worker_uid==0:
            return
        uid=peer_credentials(connection).uid
        agent=uid==ledger.agent_uid
        if not agent and not service.is_human(uid):
            return
        req=request(receive(connection)); op=req['operation']; args=req['args']
        try:
            if agent and op=='sync_fence_offline':
                data=service.synchronize(args)
            elif agent and op in ('admit_synced_offline','inspect_synced_offline'):
                job=JobBinding.from_wire(fields(args,('job',))['job'])
                data=service.admit(job) if op=='admit_synced_offline' else service.inspect(job)
            elif not agent and op=='review_proposal_offline':
                fields(args,('project','fence'))
                data=service.review(args['project'],args['fence'],uid)
            elif not agent and op=='approve_proposal_offline':
                fields(args,('project','fence','proposal'))
                data=service.approve(args['project'],args['fence'],args['proposal'],uid)
            else:
                send(connection,reply(req,error='OPERATION_DISABLED')); return
            response=reply(req,data)
        except Exception:
            response=reply(req,error='FENCE_REQUEST_REJECTED')
        send(connection,response)
    except (OSError,ValueError,RuntimeError):
        return


def serve_fences(path, group, service):
    """Test-VM listener only. No standard CLI/systemd composition or live worker."""
    if (type(service) is not WorkerFenceService or os.getuid()!=service.ledger.worker_uid or
            os.geteuid()!=service.ledger.worker_uid or os.geteuid()==0):
        raise ProtocolError('Invalid worker identity')
    path=absolute(str(path)); trusted_ancestors(path)
    with unix_listener(path,group) as listener:
        while True:
            connection,_=listener.accept()
            with connection:
                handle_fence(connection,service)


def operator_review(path, worker_uid, project, token):
    _operator_identity(worker_uid)
    ident(project,ProjectId); integer(token,1,MAX_INT)
    data=fields(_rpc(path,worker_uid,'review_proposal_offline',{'project':project,'fence':token}),
        ('job','physical_review','proposal','fence_ack','execution_enabled'))
    job=JobBinding.from_wire(data['job']); review=data['physical_review']; ack=data['fence_ack']
    if (job.data['project']!=project or job.data['fence']!=token or
            type(review) is not dict or review.get('job')!=job.digest.value or
            review.get('execution_enabled') is not False or data['execution_enabled'] is not False):
        raise ProtocolError('Invalid proposal response')
    validate_image_review(review, 'image_attestation' in review)
    fields(ack,('protocol','status','epoch','project','fence','request_id','execution_enabled','receipt'))
    check_ack(ack,{'epoch':job.data['epoch'],'project':project,'fence':token,'request_id':ack['request_id']})
    if data['proposal']!=_proposal_digest(job,canonical(review),ack):
        raise ProtocolError('Proposal response digest mismatch')
    return data


def operator_approve(path, worker_uid, project, token, proposal):
    _operator_identity(worker_uid)
    ident(project,ProjectId); integer(token,1,MAX_INT); _digest(proposal)
    data=fields(_rpc(path,worker_uid,'approve_proposal_offline',{'project':project,'fence':token,'proposal':proposal}),
        ('protocol','status','project','fence','human_uid','proposal','approved','execution_enabled','receipt'))
    at=integer(data['approved'],1,MAX_INT)
    if canonical(data)!=canonical(_approved_record(project,token,os.geteuid(),proposal,at)):
        raise ProtocolError('Approval acknowledgement mismatch')
    return data


def _operator_identity(worker_uid):
    if os.getuid()!=os.geteuid() or os.geteuid()==0 or _uid(worker_uid)==os.geteuid():
        raise ProtocolError('Distinct nonroot operator required')
