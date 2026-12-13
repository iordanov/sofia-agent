"""Offline wire format and configuration contracts; no real network calls."""
import copy
import json
from pathlib import Path
import socket
import struct
from threading import Thread
from uuid import UUID
import pytest
from sofia.domain import ProjectId, ActionKind, Digest
from sofia.domain.errors import SofiaError
from sofia.integration import protocol as p
from sofia.integration.config import parse_config, absolute, trusted_ancestors
from sofia.integration.policy_binding import binding
from sofia.integration.rpc import _plan, dispatch, summarize


EXAMPLE = Path(__file__).resolve().parents[2]/'config/examples/offline.json'
REQ={'version':1,'nonce':'a'*32,'operation':'health','args':{}}


@pytest.mark.parametrize('raw',[b'',b'[]',b'null',b'{"a":1,"a":2}',b'{"a":NaN}',b'{"a":Infinity}',b'{"a":1e999}',b'{"a":1.0}',b'\xff',b'{',b' '* (p.MAX_FRAME+1)])
def test_invalid_json(raw):
    with pytest.raises(p.ProtocolError): p.decode(raw)


@pytest.mark.parametrize('change',[{'version':True},{'version':2},{'nonce':'a'*31},{'nonce':'Z'*32},{'operation':''},{'args':[]},{'uid':1},{'scope':{}}])
def test_envelope(change):
    with pytest.raises(p.ProtocolError): p.request({**REQ,**change})


def test_roundtrip():
    a,b=socket.socketpair()
    with a,b:
        p.send(a,REQ)
        assert p.request(p.receive(b))==REQ
        result=p.reply(REQ,{'execution_enabled':False})
        p.send(b,result)
        assert p.check_reply(p.receive(a),REQ)==result


@pytest.mark.parametrize('size',[0,p.MAX_FRAME+1,2**32-1])
def test_frame_size(size):
    a,b=socket.socketpair()
    with a,b:
        a.sendall(struct.pack('!I',size))
        with pytest.raises(p.ProtocolError): p.receive(b)


def test_truncated_frame():
    a,b=socket.socketpair()
    with a,b:
        a.sendall(struct.pack('!I',10)+b'{}'); a.shutdown(socket.SHUT_WR)
        with pytest.raises(p.ProtocolError): p.receive(b)


def test_no_data_deadline():
    a,b=socket.socketpair()
    with a,b:
        with pytest.raises((TimeoutError,p.ProtocolError)): p.receive(b,timeout=.02)


@pytest.mark.parametrize('change',[{'nonce':'b'*32},{'ok':1},{'version':2},{'extra':0},{'error':'raw secret'}])
def test_bad_response(change):
    with pytest.raises(p.ProtocolError): p.check_reply({**p.reply(REQ,{}),**change},REQ)


def test_error_response():
    assert p.check_reply(p.reply(REQ,error='ACCESS_DENIED'),REQ)['ok'] is False
    with pytest.raises(p.ProtocolError): p.check_reply(p.reply(REQ,error='bad error'),REQ)


@pytest.mark.parametrize('path',['relative','/tmp/../etc','/tmp//x','/tmp/./x','/tmp/x/','/a\x00b'])
def test_paths(path):
    with pytest.raises(p.ProtocolError): absolute(path)


def raw_config(): return json.loads(EXAMPLE.read_text())
def parse(obj): return parse_config(json.dumps(obj).encode())


def test_example_config_and_binding():
    cfg=parse(raw_config()); assert cfg.service_uid==21001
    assert cfg.engine.projects[0].profiles[0].kind is ActionKind.BUILD
    assert len(binding(cfg).value)==64
    reordered=raw_config(); reordered['projects'][0]['members'][0]['roles'].reverse()
    assert binding(parse(reordered))==binding(cfg)
    changed=raw_config(); changed['projects'][0]['paths'][0]['prefix']='lib'
    assert binding(parse(changed))!=binding(cfg)


@pytest.mark.parametrize('key,value',[('version',True),('service_uid',0),('service_uid',21004),('socket_group',0),('peers',[]),('projects',[]),('state_dir','relative'),('socket','/var/lib/sofia-agent/sock'),('live_api',True),('worker_enabled',True)])
def test_bad_config(key,value):
    obj=raw_config(); obj[key]=value
    with pytest.raises((ValueError,SofiaError)): parse(obj)


@pytest.mark.parametrize('mutation',[
    lambda c:c['peers'].append(c['peers'][0]),
    lambda c:c['peers'][0].update(uid=0),
    lambda c:c['projects'][0]['members'][0].update(allowed=['git_push']),
    lambda c:c['projects'][0]['members'][0].update(allowed=['model_context']),
    lambda c:c['projects'][0]['members'][0].update(roles=['admin']),
    lambda c:c['projects'][0]['members'][0].update(actor=str(UUID(int=999))),
    lambda c:c['projects'][0]['paths'][0].update(prefix='.ssh'),
    lambda c:c['projects'][0]['profiles'][0].update(argv=['/bin/sh','-c','make']),
    lambda c:c['projects'][0]['profiles'][0].update(argv=['/usr/bin/python','-c','print(1)']),
    lambda c:c['projects'][0]['profiles'][0].update(digest='0'*64),
])
def test_nested_bad_config(mutation):
    obj=raw_config(); mutation(obj)
    with pytest.raises((ValueError,SofiaError)): parse(obj)


def plan_args():
    return {'project':str(UUID(int=2)),'task':str(UUID(int=3)),'revision':1,
            'actions':[{'kind':'read_file','payload':{'path':'src/main.asm'},'depends_on':[]}]}


def test_manual_plan_local_ids():
    project=ProjectId(UUID(int=2)); a=plan_args()
    a['actions'].append({'kind':'build','payload':{'profile':'make','digest':'0'*64},'depends_on':[0]})
    task,plan=_plan(a,project)
    assert plan.actions[1].depends_on==(plan.actions[0].id,)
    assert _plan(a,project)[1].actions[0].id != plan.actions[0].id


@pytest.mark.parametrize('mutation',[
    lambda a:a['actions'][0].update(kind='model_context'),
    lambda a:a['actions'][0].update(kind='git_push'),
    lambda a:a['actions'][0].update(depends_on=[0]),
    lambda a:a['actions'][0].update(id=str(UUID(int=4))),
    lambda a:a['actions'][0]['payload'].update(argv=['/bin/sh']),
    lambda a:a['actions'][0]['payload'].update(path='../secret'),
    lambda a:a['actions'][0]['payload'].update(expected='bad'),
    lambda a:a.update(revision=True),
    lambda a:a.update(actions=[]),
    lambda a:a.update(actor=str(UUID(int=1))),
])
def test_manual_plan_negative(mutation):
    a=plan_args(); mutation(a)
    with pytest.raises((ValueError,SofiaError)): _plan(a,ProjectId(UUID(int=2)))


def test_no_arbitrary_response():
    with pytest.raises(p.ProtocolError): summarize({'secret':'not allowed'})


def test_untrusted_parent(tmp_path):
    d=tmp_path/'insecure';d.mkdir(mode=0o777);d.chmod(0o777)
    with pytest.raises(p.ProtocolError): trusted_ancestors(d/'config')
    link=tmp_path/'link';link.symlink_to(d,target_is_directory=True)
    with pytest.raises(p.ProtocolError): trusted_ancestors(link/'config')
