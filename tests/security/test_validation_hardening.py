"""v0.11 regression tests for request admission and strict wire parsing."""
import socket
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Thread
from uuid import uuid4
import pytest
from sofia.adapters.outbound.storage import SQLiteUnitOfWork
from sofia.adapters.outbound.storage.schema import APP_ID, MIGRATIONS, checksum
from sofia.application.errors import PersistenceError
from sofia.integration import protocol as p
from sofia.integration.config import absolute
from sofia.integration.replay import RpcReplayGuard, RequestReplay, RequestLimit
from sofia.integration.rpc import handle


@pytest.mark.parametrize('raw', [b'{"x":"\\ud800"}', b'{"\\udfff":0}', b'{"x":["\\udc00"]}',
    b'{"x":'+b'['*33+b'0'+b']'*33+b'}', b'{"x":['+b'0,'*32768+b'0]}'])
def test_invalid_unicode_or_structure(raw):
    with pytest.raises(p.ProtocolError): p.decode(raw)


def test_valid_supplementary_character_and_bounded_depth():
    assert p.decode(b'{"x":"\\ud83d\\ude00"}') == {'x':'😀'}
    assert p.decode(b'{"x":'+b'['*30+b'0'+b']'*30+b'}')


@pytest.mark.parametrize('value',['//tmp/config','//','/'])
def test_noncanonical_config_absolute(value):
    with pytest.raises(p.ProtocolError): absolute(value)


@pytest.fixture
def store(tmp_path):
    d=tmp_path/'state'; d.mkdir(mode=0o700)
    return SQLiteUnitOfWork(d)


def test_replay_survives_reopen(store):
    n=uuid4().hex; RpcReplayGuard(store).claim(1,n)
    reopened=SQLiteUnitOfWork(store.directory)
    with pytest.raises(RequestReplay): RpcReplayGuard(reopened).claim(1,n)
    RpcReplayGuard(reopened).claim(2,n)  # independent authenticated UID
    with reopened.transaction():
        assert reopened._run('SELECT count(*) FROM rpc_claims',()).fetchone()==(2,)


@pytest.mark.parametrize('uid,nonce',[(0,'a'*32),(True,'a'*32),(-1,'a'*32),(2**31,'a'*32),(1,'A'*32),(1,'a'*31),(1,None)])
def test_invalid_claim(store,uid,nonce):
    with pytest.raises(p.ProtocolError): RpcReplayGuard(store).claim(uid,nonce)
    with store.transaction(): assert store._run('SELECT count(*) FROM rpc_claims',()).fetchone()==(0,)


def test_claim_quota(store,monkeypatch):
    import sofia.integration.replay as r
    monkeypatch.setattr(r,'MAX_CLAIMS_PER_UID',2)
    guard=RpcReplayGuard(store)
    guard.claim(1,'a'*32); guard.claim(1,'b'*32)
    with pytest.raises(RequestReplay): guard.claim(1,'a'*32)
    with pytest.raises(RequestLimit): guard.claim(1,'c'*32)
    guard.claim(2,'c'*32)


def test_two_connections_one_claim(store):
    n=uuid4().hex; guards=[RpcReplayGuard(store),RpcReplayGuard(SQLiteUnitOfWork(store.directory))]
    barrier=Barrier(2)
    def run(guard):
        barrier.wait(timeout=3)
        try: guard.claim(1,n); return 'admitted'
        except RequestReplay: return 'replay'
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(run,guards))==['admitted','replay']


def test_database_v4_migration(store):
    # Build an authentic older schema without editing any historical migration.
    old=store.directory.parent/'old'; old.mkdir(mode=0o700)
    db=old/'state.sqlite3'
    with sqlite3.connect(db) as c:
        c.execute('CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, checksum TEXT NOT NULL)')
        for i,m in enumerate(MIGRATIONS[:4],1):
            for sql in m: c.execute(sql)
            c.execute('INSERT INTO schema_migrations VALUES(?,?)',(i,checksum(m)))
        c.execute(f'PRAGMA application_id={APP_ID}'); c.execute('PRAGMA user_version=4')
        c.execute('INSERT INTO integration_binding VALUES(1,?)',('a'*64,))
    db.chmod(0o600)
    u=SQLiteUnitOfWork(old)
    with u.transaction():
        assert u._run('PRAGMA user_version',()).fetchone()==(len(MIGRATIONS),)
        assert u._run('SELECT digest FROM integration_binding',()).fetchone()==('a'*64,)
        assert u._run('SELECT count(*) FROM rpc_claims',()).fetchone()==(0,)
    RpcReplayGuard(u).claim(1,'a'*32)


def test_claim_sql_constraints(store):
    for uid,n in [(0,'a'*32),(1,'g'*32),(1,'a')]:
        with pytest.raises(PersistenceError),store.transaction():
            store._run('INSERT INTO rpc_claims VALUES(?,?)',(uid,n))


def test_quarantined_claim_blocked(store):
    with store.transaction(): store._run('INSERT INTO restore_quarantine VALUES(1)',())
    with pytest.raises(PersistenceError): RpcReplayGuard(store).claim(1,'a'*32)


def _wire(req, replay, monkeypatch, dispatch, allowed=True):
    import sofia.integration.rpc as rpc
    monkeypatch.setattr(rpc,'dispatch',dispatch)
    a,b=socket.socketpair()
    with a,b:
        # Root harness uses a mocked nonroot credential only in this test.
        from sofia.infrastructure.linux.peer import PeerCredentials
        monkeypatch.setattr(rpc,'peer_credentials',lambda conn:PeerCredentials(1,123,123))
        def serve_one():
            handle(b,object(),{123} if allowed else set(),replay)
            b.shutdown(socket.SHUT_RDWR)
        t=Thread(target=serve_one);t.start()
        if allowed:
            p.send(a,req)
            result=p.receive(a)
        else:
            assert a.recv(1)==b''
            result=None
        t.join(3);assert not t.is_alive()
        return result


def _req(operation='task_create'):
    return {'version':1,'nonce':uuid4().hex,'operation':operation,'args':{}}


def test_wire_replay_prevents_second_dispatch(store,monkeypatch):
    calls=[]; req=_req(); guard=RpcReplayGuard(store)
    def dispatch(*args): calls.append(1);return {'ok':True}
    assert _wire(req,guard,monkeypatch,dispatch)['ok']
    assert _wire(req,RpcReplayGuard(SQLiteUnitOfWork(store.directory)),monkeypatch,dispatch)['error']=='REQUEST_REPLAY'
    assert calls==[1]


def test_failed_mutation_still_claimed(store,monkeypatch):
    calls=[];req=_req();guard=RpcReplayGuard(store)
    def fail(*args): calls.append(1);raise ValueError('sensitive raw data')
    assert _wire(req,guard,monkeypatch,fail)['error']=='INVALID_REQUEST'
    assert _wire(req,guard,monkeypatch,fail)['error']=='REQUEST_REPLAY'
    assert calls==[1]


def test_read_only_request_repeatable(store,monkeypatch):
    calls=[];req=_req('project_get');guard=RpcReplayGuard(store)
    def read(*args): calls.append(1);return {}
    assert _wire(req,guard,monkeypatch,read)['ok']
    assert _wire(req,guard,monkeypatch,read)['ok']
    assert calls==[1,1]
    with store.transaction(): assert store._run('SELECT count(*) FROM rpc_claims',()).fetchone()==(0,)


def test_missing_or_unavailable_guard_denies_before_dispatch(store,monkeypatch):
    req=_req()
    def forbidden(*args): pytest.fail('must not dispatch')
    assert _wire(req,None,monkeypatch,forbidden)['error']=='ACCESS_DENIED'
    with store.transaction(): store._run('INSERT INTO restore_quarantine VALUES(1)',())
    assert _wire(req,RpcReplayGuard(store),monkeypatch,forbidden)['error']=='PERSISTENCE_ERROR'


def test_unauthenticated_does_not_consume_claim(store,monkeypatch):
    req=_req();guard=RpcReplayGuard(store)
    def forbidden(*args): pytest.fail('must not dispatch')
    assert _wire(req,guard,monkeypatch,forbidden,allowed=False) is None
    with store.transaction(): assert store._run('SELECT count(*) FROM rpc_claims',()).fetchone()==(0,)


def test_unknown_route_does_not_claim(store,monkeypatch):
    req=_req('arbitrary');guard=RpcReplayGuard(store)
    def forbidden(*args): pytest.fail('must not dispatch')
    assert _wire(req,guard,monkeypatch,forbidden)['error']=='INVALID_REQUEST'
    with store.transaction(): assert store._run('SELECT count(*) FROM rpc_claims',()).fetchone()==(0,)


@pytest.mark.parametrize('raw',[b'{"n":9223372036854775808}', b'{"n":-9223372036854775809}', b'{"n":'+b'9'*5000+b'}'])
def test_integer_bound(raw):
    with pytest.raises(p.ProtocolError): p.decode(raw)


def test_integer_boundary():
    assert p.decode(b'{"a":9223372036854775807,"b":-9223372036854775808}') == {'a':2**63-1,'b':-2**63}


@pytest.mark.parametrize('path',['relative.sock','//tmp/control.sock','\x00abstract','/tmp/../control.sock'])
def test_client_requires_canonical_path(monkeypatch,path):
    import sofia.integration.rpc as rpc
    def no_socket(*args,**kwargs): pytest.fail('must validate before socket creation')
    monkeypatch.setattr(rpc.socket,'socket',no_socket)
    with pytest.raises(p.ProtocolError): rpc.call(path,123,_req('project_get'))


@pytest.mark.parametrize('operation',['model_propose','grant_model','fail','build','test'])
def test_disabled_operations_never_claim_or_dispatch(store,monkeypatch,operation):
    guard=RpcReplayGuard(store)
    def forbidden(*args): pytest.fail('must not dispatch')
    assert _wire(_req(operation),guard,monkeypatch,forbidden)['error']=='ACCESS_DENIED'
    with store.transaction(): assert store._run('SELECT count(*) FROM rpc_claims',()).fetchone()==(0,)


def test_requires_real_storage():
    with pytest.raises(ValueError): RpcReplayGuard(object())
