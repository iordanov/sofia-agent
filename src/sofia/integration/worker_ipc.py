"""Separate-UID authenticated worker health channel. Execution permanently disabled.

This channel deliberately does not carry actions, snapshots, credentials or
commands. It is not evidence that the actual sandbox is operational.
"""
import os
from uuid import uuid4
from sofia.infrastructure.linux.peer import peer_credentials, unix_listener
from .config import absolute, trusted_ancestors
from .protocol import request, receive, send, reply, fields, integer, ProtocolError
from .rpc import call


def handle_health(connection, agent_uid):
    try:
        if os.geteuid() == 0 or agent_uid <= 0 or agent_uid == os.geteuid() or peer_credentials(connection).uid != agent_uid:
            return
        req = request(receive(connection))
        if req['operation'] != 'health' or req['args'] != {}:
            send(connection,reply(req,error='EXECUTION_DISABLED'))
            return
        send(connection,reply(req,{'protocol':1,'execution_enabled':False}))
    except (OSError,ValueError,RuntimeError):
        return


def serve_health(path, group, agent_uid):
    integer(agent_uid,1,2**31-1)
    if os.geteuid()==0 or os.getuid()!=os.geteuid() or agent_uid==os.geteuid():
        raise ProtocolError('Distinct nonroot worker identity required')
    path=absolute(str(path)); trusted_ancestors(path)
    with unix_listener(path,group) as listener:
        while True:
            conn,_=listener.accept()
            with conn:
                handle_health(conn,agent_uid)


def probe(path, worker_uid):
    integer(worker_uid,1,2**31-1)
    if os.geteuid()==0 or os.getuid()!=os.geteuid() or worker_uid==os.geteuid():
        raise ProtocolError('Distinct nonroot agent identity required')
    req={'version':1,'nonce':uuid4().hex,'operation':'health','args':{}}
    result=call(absolute(str(path)),worker_uid,req)
    if not result['ok']:
        raise ProtocolError('Worker health rejected')
    data=fields(result['data'],('protocol','execution_enabled'))
    if type(data['protocol']) is not int or data['protocol']!=1 or data['execution_enabled'] is not False:
        raise ProtocolError('Unexpected worker health state')
    return data
