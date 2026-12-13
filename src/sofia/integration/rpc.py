"""Authenticated local RPC. Explicit DTO routes only; no model, shell, or worker dispatch."""
import socket
from uuid import uuid4
from sofia.domain import (ProjectId, TaskId, ActionId, ApprovalId, Action, Plan, ActionKind,
                          PathPayload, ProfilePayload, RelativePath, Digest, Task, Project, Approval, MemoryEntry, KnowledgeClass)
from sofia.domain.errors import SofiaError, AccessDenied
from sofia.application.security import Operation
from sofia.infrastructure.linux.peer import peer_credentials, unix_listener
from .config import OFFLINE_KINDS, absolute
from .replay import RpcReplayGuard
from .protocol import (ProtocolError, fields, integer, text, ident, request, receive, send, reply,
                       check_reply, TIMEOUT)


def _digest(s):
    return Digest(text(s,64))


def _path(s):
    return RelativePath(text(s,512))


def _task(args):
    return ident(args['task'], TaskId)


def _action(args):
    return ident(args['action'], ActionId)


def _plan(args, project):
    fields(args, ('project','task','revision','actions'))
    task = _task(args)
    revision = integer(args['revision'],1,2**31-1)
    raw = args['actions']
    if type(raw) is not list or not 1 <= len(raw) <= 64:
        raise ProtocolError('Invalid plan size')
    ids = tuple(ActionId(uuid4()) for _ in raw)
    actions = []
    for i, a in enumerate(raw):
        fields(a, ('kind','payload','depends_on'))
        kind = ActionKind(text(a['kind'],40))
        if kind not in OFFLINE_KINDS:
            raise ProtocolError('Action disabled')
        dep = a['depends_on']
        if type(dep) is not list or len(dep)>i:
            raise ProtocolError('Invalid dependencies')
        deps = tuple(ids[integer(d,0,i-1)] for d in dep)
        payload = a['payload']
        if kind in (ActionKind.READ_FILE, ActionKind.APPLY_PATCH, ActionKind.DELETE):
            fields(payload, ('path',), ('expected','patch'))
            value = PathPayload(_path(payload['path']),_digest(payload['expected']) if 'expected' in payload else None,
                                _digest(payload['patch']) if 'patch' in payload else None)
        else:
            fields(payload, ('profile','digest'))
            value = ProfilePayload(text(payload['profile'],128),_digest(payload['digest']))
        actions.append(Action(ids[i],task,project,kind,value,deps))
    return (task, Plan(task,project,revision,tuple(actions)))


_TASK_ONLY = {Operation.TASK_GET,Operation.BEGIN_PLAN,Operation.START,Operation.PAUSE,
              Operation.VALIDATE,Operation.RECOVER,Operation.RESUME,Operation.REPLAN,Operation.CANCEL}
_PROJECT_ONLY = {Operation.PROJECT_GET,Operation.WORKSPACE_HEAD,Operation.MEMORY_QUERY}


def dispatch(gateway, peer, req):
    op = Operation(req['operation'])
    args = req['args']
    project = ident(args.get('project'),ProjectId)
    if op in _TASK_ONLY:
        fields(args, ('project','task')); params = (_task(args),)
    elif op in _PROJECT_ONLY:
        fields(args, ('project',)); params = ()
    elif op is Operation.TASK_CREATE:
        fields(args, ('project','goal'))
        params = (text(args['goal'],1024),0)  # API budget is always zero at this boundary
    elif op in (Operation.ACCEPT_PLAN,Operation.CORRECT):
        params = _plan(args,project)
    elif op is Operation.STAGE_PATCH:
        fields(args, ('project','path','replacement'))
        replacement = args['replacement']
        if type(replacement) is not str or len(replacement)>65536:
            raise ProtocolError('Invalid replacement')
        params = (_path(args['path']), replacement.encode('utf-8'))
    elif op in (Operation.PIN,Operation.GRANT):
        fields(args, ('project','task','action'))
        params = (_task(args),_action(args))
    elif op is Operation.REVOKE:
        fields(args, ('project','task','approval'))
        params = (_task(args),ident(args['approval'],ApprovalId))
    elif op is Operation.STEP:
        fields(args, ('project','task'), ('approval',))
        params = (_task(args),ident(args['approval'],ApprovalId) if 'approval' in args else None)
    elif op is Operation.MEMORY_APPEND:
        fields(args, ('project','task','source_digest','content_digest','classification','revision'))
        entry = MemoryEntry(project,_digest(args['source_digest']),KnowledgeClass(text(args['classification'],20)),
                            integer(args['revision'],1,2**31-1),_digest(args['content_digest']))
        params = (_task(args),entry)
    elif op is Operation.REPORT:
        fields(args, ('project','action')); params = (_action(args),)
    else:
        raise AccessDenied('Operation disabled')
    return summarize(gateway.invoke(peer,project,op,*params))


def summarize(value):
    """Explicit projection: no source, goals, secrets, raw exceptions or arbitrary objects."""
    if type(value) is Task:
        return {'task':str(value.id),'project':str(value.project_id),'state':value.state.value,'revision':value.revision,
                'actions':[{'id':str(a.id),'kind':a.kind.value,'digest':a.digest.value} for a in value.plan.actions] if value.plan else [],
                'results':[{'action':str(r.action_id),'outcome':r.outcome.value,'evidence':r.evidence.value if r.evidence else None} for r in value.results],
                'unresolved':bool(value.intent or value.has_unknown)}
    if type(value) is Approval:
        return {'approval':str(value.id),'action':str(value.action_id),'digest':value.action_digest.value,'expires_at':value.expires_at.isoformat(),'revoked':value.revoked}
    if type(value) is Project:
        return {'project':str(value.id),'policy_version':value.policy_version.value}
    if type(value) is MemoryEntry:
        return {'project':str(value.project_id),'revision':value.revision,'classification':value.classification.value,
                'source_digest':value.source_ref.value,'content_digest':value.content_digest.value}
    if type(value) is tuple and len(value)<=256 and all(type(v) is MemoryEntry for v in value):
        return [summarize(v) for v in value]
    if type(value) is Digest:
        return {'digest':value.value}
    if type(value) is dict and set(value) in ({'revision','digest'},{'digest','bytes'}):
        return value
    raise ProtocolError('Unsupported result')


# Only pure status/projection operations are safe to repeat without a claim.
_READ_ONLY = frozenset({Operation.TASK_GET, Operation.PROJECT_GET, Operation.WORKSPACE_HEAD,
                        Operation.MEMORY_QUERY, Operation.REPORT})
_MUTATING = frozenset({Operation.TASK_CREATE, Operation.BEGIN_PLAN, Operation.ACCEPT_PLAN,
    Operation.START, Operation.PAUSE, Operation.CORRECT, Operation.STEP, Operation.VALIDATE,
    Operation.RECOVER, Operation.RESUME, Operation.REPLAN, Operation.CANCEL,
    Operation.MEMORY_APPEND, Operation.GRANT, Operation.REVOKE, Operation.STAGE_PATCH, Operation.PIN})


def handle(connection, gateway, allowed_uids, replay=None):
    """Read only authenticated peers. Malformed frames close without a response."""
    try:
        cred = peer_credentials(connection)
        if cred.uid == 0 or cred.uid not in allowed_uids:
            return
        req = request(receive(connection))
        try:
            operation = Operation(req['operation'])
            if operation not in _READ_ONLY | _MUTATING:
                raise AccessDenied('Operation disabled')
            if operation in _MUTATING:
                if type(replay) is not RpcReplayGuard:
                    raise AccessDenied('Mutation requires persistent request claim')
                # Commit before the use case: lost replies do not permit retry with
                # the same nonce, even if the use case failed or never began.
                replay.claim(cred.uid, req['nonce'])
            data = dispatch(gateway,connection,req)
            result = reply(req,data)
        except SofiaError as e:
            # Missing records and authorization failures must not reveal other-project existence.
            code = 'ACCESS_DENIED' if e.code in ('NOT_FOUND','ACCESS_DENIED','AUTHORIZATION_ERROR') else e.code
            result = reply(req,error=code)
        except (ValueError,TypeError,KeyError,UnicodeError,RecursionError):
            result = reply(req,error='INVALID_REQUEST')
        except Exception:
            result = reply(req,error='INTERNAL_ERROR')
        send(connection,result)
    except (OSError,ValueError,RuntimeError):
        return


def serve(config):
    from .composition import compose_offline, service_lock
    with service_lock(config):
        gateway = compose_offline(config)
        from sofia.adapters.outbound.storage import SQLiteUnitOfWork
        replay = RpcReplayGuard(SQLiteUnitOfWork(config.state_dir))
        with unix_listener(config.socket,config.socket_group) as listener:
            while True:
                connection,_ = listener.accept()
                with connection:
                    handle(connection,gateway,{uid for uid,_ in config.peers},replay)


def call(path, server_uid, req):
    """Pin the server UID before sending any bytes; no auto-retry on disconnect."""
    request(req)
    path = absolute(str(path))
    integer(server_uid,1,2**31-1)
    if server_uid == 0:
        raise ProtocolError('Nonroot server required')
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
        conn.settimeout(TIMEOUT)
        conn.connect(str(path))
        if peer_credentials(conn).uid != server_uid:
            raise ProtocolError('Unexpected server UID')
        send(conn,req)
        return check_reply(receive(conn),req)
