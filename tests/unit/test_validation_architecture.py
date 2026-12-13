"""Static source dependency guard and CLI/health contract tests; no live jobs."""
import ast
import importlib.util
import io
import json
from pathlib import Path
import socket
import sys
import threading
import pytest
from sofia.integration import __main__ as cli
from sofia.integration import worker_ipc as worker
from sofia.integration.protocol import ProtocolError, send, receive

ROOT=Path(__file__).resolve().parents[2]/'src/sofia'


def imports(path):
    parts=path.relative_to(ROOT).with_suffix('').parts
    package='.'.join(('sofia',*parts[:-1]))
    for node in ast.walk(ast.parse(path.read_text(encoding='utf-8'), filename=str(path))):
        if isinstance(node,ast.Import):
            yield from (alias.name for alias in node.names)
        elif isinstance(node,ast.ImportFrom):
            target=importlib.util.resolve_name('.'*node.level+(node.module or ''),package) if node.level else node.module or ''
            yield target


@pytest.mark.parametrize('layer,allowed',[
    ('domain',{'domain'}),('application',{'application','domain'}),
    ('infrastructure',{'infrastructure'}),('adapters/inbound',{'adapters','application','domain','infrastructure'}),
    ('adapters/outbound',{'adapters','application','domain','infrastructure'})])
def test_layer_imports(layer,allowed):
    # Infrastructure imports from inbound are allowed for kernel credentials, not outbound.
    for path in (ROOT/layer).rglob('*.py'):
        for target in imports(path):
            if target.startswith('sofia.'):
                assert target.split('.')[1] in allowed, (path,target)
                if layer=='adapters/inbound': assert not target.startswith('sofia.adapters.outbound'),(path,target)
                if layer=='adapters/outbound': assert not target.startswith('sofia.adapters.inbound'),(path,target)
            if layer in ('domain','application'):
                assert target.split('.')[0] not in {'os','socket','subprocess','sqlite3','http','urllib','requests','openai','ctypes','pathlib'},(path,target)


def test_domain_no_dynamic_imports():
    for layer in ('domain','application'):
        for path in (ROOT/layer).rglob('*.py'):
            for node in ast.walk(ast.parse(path.read_text())):
                if isinstance(node,ast.Call):
                    assert not (isinstance(node.func,ast.Name) and node.func.id in {'eval','exec','__import__','open'}),(path,node.lineno)
                    assert not (isinstance(node.func,ast.Attribute) and node.func.attr=='import_module'),(path,node.lineno)


def test_cli_help(capsys):
    with pytest.raises(SystemExit) as exc: cli.main(['--help'])
    assert exc.value.code==0 and 'execution disabled' in capsys.readouterr().out


def test_cli_preflight(monkeypatch,capsys):
    monkeypatch.setattr(cli,'preflight',lambda:print('{"execution_enabled":false}'))
    assert cli.main(['preflight'])==0 and json.loads(capsys.readouterr().out)=={'execution_enabled':False}


@pytest.mark.parametrize('ok',[True,False])
def test_cli_call(monkeypatch,capsys,ok):
    monkeypatch.setattr(sys,'stdin',io.TextIOWrapper(io.BytesIO(b'{"operation":"project_get","args":{}}')))
    def call(path,uid,req):
        assert path==Path('/tmp/control.sock') and uid==123 and req['version']==1 and len(req['nonce'])==32
        return {'ok':ok}
    monkeypatch.setattr(cli,'call',call)
    assert cli.main(['call','--socket','/tmp/control.sock','--server-uid','123'])==(0 if ok else 2)
    assert json.loads(capsys.readouterr().out)=={'ok':ok}


@pytest.mark.parametrize('raw',[b'{"operation":"project_get","args":{},"uid":0}', b'{"operation":"project_get","args":{},"secret":"dummy-sensitive"}',b'{'])
def test_cli_malformed_redacted(monkeypatch,capsys,raw):
    monkeypatch.setattr(sys,'stdin',io.TextIOWrapper(io.BytesIO(raw)))
    def fail(*args): pytest.fail('must not send invalid input')
    monkeypatch.setattr(cli,'call',fail)
    assert cli.main(['call','--socket','/tmp/control.sock','--server-uid','123'])==2
    captured=capsys.readouterr(); assert not captured.out and 'dummy-sensitive' not in captured.err


@pytest.mark.parametrize('command',['initialize','serve'])
def test_cli_service_routes(monkeypatch,capsys,command):
    config=object();monkeypatch.setattr(cli,'load_config',lambda path:config)
    monkeypatch.setattr(cli.signal,'signal',lambda *args:None)
    seen=[]
    def route(c): seen.append(c); return {'execution_enabled':False}
    monkeypatch.setattr(cli,command,route)
    assert cli.main([command,'--config','/tmp/config'])==0 and seen==[config]
    if command=='initialize': assert json.loads(capsys.readouterr().out)=={'execution_enabled':False}


def test_cli_worker_routes(monkeypatch,capsys):
    monkeypatch.setattr(cli.signal,'signal',lambda *args:None)
    seen=[]
    monkeypatch.setattr(cli,'serve_health',lambda *args:seen.append(args))
    assert cli.main(['worker-health','--socket','/tmp/health.sock','--group','3','--agent-uid','4'])==0
    assert seen==[(Path('/tmp/health.sock'),3,4)]
    monkeypatch.setattr(cli,'probe',lambda *args:{'execution_enabled':False})
    assert cli.main(['worker-probe','--socket','/tmp/health.sock','--worker-uid','5'])==0
    assert json.loads(capsys.readouterr().out)=={'execution_enabled':False}


def test_cli_interrupted(monkeypatch):
    def stop(): raise KeyboardInterrupt()
    monkeypatch.setattr(cli,'preflight',stop)
    assert cli.main(['preflight'])==130
    with pytest.raises(SystemExit) as exc: cli._terminate(None,None)
    assert exc.value.code==0


@pytest.mark.parametrize('op,args,ok',[('health',{},True),('execute',{},False),('health',{'argv':['make']},False)])
def test_worker_health_only(monkeypatch,op,args,ok):
    from sofia.infrastructure.linux.peer import PeerCredentials
    monkeypatch.setattr(worker.os,'geteuid',lambda:124)
    monkeypatch.setattr(worker,'peer_credentials',lambda conn:PeerCredentials(1,123,123))
    a,b=socket.socketpair()
    with a,b:
        t=threading.Thread(target=worker.handle_health,args=(b,123));t.start()
        req={'version':1,'nonce':'a'*32,'operation':op,'args':args}
        send(a,req);result=receive(a);t.join(3)
        assert not t.is_alive() and result['ok'] is ok
        if ok: assert result['data']=={'protocol':1,'execution_enabled':False}
        else: assert result['error']=='EXECUTION_DISABLED'


@pytest.mark.parametrize('data',[{'protocol':1,'execution_enabled':True},{'protocol':True,'execution_enabled':False},{'protocol':2,'execution_enabled':False},{'protocol':1,'execution_enabled':False,'extra':0}])
def test_worker_probe_rejects_bad_health(monkeypatch,data):
    monkeypatch.setattr(worker.os,'getuid',lambda:123);monkeypatch.setattr(worker.os,'geteuid',lambda:123)
    monkeypatch.setattr(worker,'call',lambda *args:{'ok':True,'data':data})
    with pytest.raises(ProtocolError): worker.probe('/tmp/health.sock',124)


def test_worker_probe_accepts_only_disabled(monkeypatch):
    monkeypatch.setattr(worker.os,'getuid',lambda:123);monkeypatch.setattr(worker.os,'geteuid',lambda:123)
    monkeypatch.setattr(worker,'call',lambda *args:{'ok':True,'data':{'protocol':1,'execution_enabled':False}})
    assert worker.probe('/tmp/health.sock',124)=={'protocol':1,'execution_enabled':False}
