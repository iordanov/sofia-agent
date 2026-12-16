"""No VM, privileged code or live worker on the host."""
import os
from pathlib import Path
import subprocess
import sys
import time
from unittest.mock import patch
import pytest
from sofia.domain import Digest
from sofia.integration.protocol import ProtocolError
from sofia.infrastructure.linux import sandbox

HERE = Path(__file__).resolve().parents[2]/'deployment/gentoo/r7'
sys.path.insert(0,str(HERE))
try:
    import worker as w
    from fixture import fixture
finally:
    sys.path.pop(0)
ROOT, TOOL = Digest.of(b'root'), Digest.of(b'tool')
JOB = fixture(100, ROOT, TOOL)
SUCCESS = sandbox.Observation('pass',0,Digest.of(w.EXPECTED).value,len(w.EXPECTED))


def test_request():
    assert w.validate_request(JOB.raw, JOB.digest, ROOT, TOOL, 100)==JOB
    cmd = sandbox.command(w.CONFIG,w.ARGV,sandbox.Limits(*w.BOUNDS))
    assert cmd[-len(w.ARGV):]==w.ARGV and '--unshare-net' in cmd and '--cap-drop' in cmd


@pytest.mark.parametrize('which',range(7))
def test_denial(which):
    args = [JOB.raw, JOB.digest, ROOT, TOOL, 100]
    i,v = [(0,JOB.raw+b' '),(1,TOOL),(2,TOOL),(3,ROOT),(4,388),(4,400),(4,True)][which]
    args[i]=v
    with pytest.raises(ProtocolError):
        w.validate_request(*args)


@pytest.mark.parametrize('key,value',[
    ('job','0'*64),('fence',True),('production_enabled',True),('status','timeout'),
    ('version',True),('extra',1),('size',True),('code',False),('sha256','a'*64)])
def test_receipt(key,value):
    raw = w.result(JOB,SUCCESS)
    obj = w.decode(raw)
    obj[key]=value
    with pytest.raises(ProtocolError):
        w.validate_result(w.canonical(obj),JOB)


def test_one_shot_denial():
    j = fixture(int(time.time()),ROOT,TOOL)
    trial=w.GuestTrial(j.digest,ROOT,TOOL)
    with patch.object(w.os,'getppid',return_value=99), patch.object(sandbox.SandboxWorker,'run') as run:
        with pytest.raises(ProtocolError,match='guest identity'):
            trial.submit(j.raw)
        with pytest.raises(ProtocolError,match='spent'):
            trial.submit(j.raw)
        run.assert_not_called()


def test_actual_preflight_denies_missing_delegation(tmp_path):
    uid=os.getuid()
    cfg=sandbox.WorkerConfig(uid+1,uid,os.getgid(),tmp_path,tmp_path,tmp_path/'missing',w.TREE)
    with pytest.raises(sandbox.IsolationError):
        sandbox.SandboxWorker(cfg).run(w.ARGV,sandbox.Limits(*w.BOUNDS))
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize('case',['pass','output_limit','timeout','error'])
def test_local_pipe_chain(case,tmp_path):
    # Fixed local probes, no guest sandbox claim. No project input.
    job=w.validate_request(JOB.raw,JOB.digest,ROOT,TOOL,100)
    (tmp_path/'Makefile').write_bytes(w.MAKEFILE)
    cmd={'pass':w.ARGV,'output_limit':(sys.executable,'-ISB','-c',"import os;os.write(1,b'x'*4097)"),
         'timeout':('/usr/bin/sleep','5'),'error':('/usr/bin/false',)}[case]
    limits=sandbox.Limits(1,*w.BOUNDS[1:])
    with subprocess.Popen(cmd,cwd=tmp_path,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},
                          stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                          start_new_session=True,close_fds=True) as p:
        try:
            obs=sandbox._collect(p,limits)
        finally:
            if p.poll() is None:
                p.kill()
            p.wait(timeout=2)
    assert obs.status==case
    assert w.validate_result(w.result(job,obs),job)==obs


def test_guest_adapter_with_simulated_environment(monkeypatch,tmp_path):
    # Exercise the adapter using a fake filesystem and fake worker boundary.
    path=tmp_path/'usr/bin'
    path.mkdir(parents=True)
    (path/'make').write_bytes(b'tool')
    monkeypatch.setattr(w,'ROOT',tmp_path)
    monkeypatch.setattr(w,'snapshot_digest',lambda path: ROOT.value)
    job=fixture(int(time.time()),ROOT,TOOL)
    trial=w.GuestTrial(job.digest,ROOT,TOOL)
    from types import SimpleNamespace
    with patch.object(w,'os',SimpleNamespace(getuid=lambda:65534,geteuid=lambda:65534,
          getgid=lambda:65534,getegid=lambda:65534,getgroups=lambda:[],getppid=lambda:1)), \
          patch.object(Path,'lstat',return_value=SimpleNamespace(st_mode=0o100555,st_uid=0,st_size=4)), \
          patch.object(w.SandboxWorker,'preflight'),patch.object(w.SandboxWorker,'run',return_value=SUCCESS) as run:
        assert w.validate_result(trial.submit(job.raw),job)==SUCCESS
        run.assert_called_once_with(w.ARGV,sandbox.Limits(*w.BOUNDS))
        with pytest.raises(ProtocolError,match='spent'):
            trial.submit(job.raw)


def test_guest_entry_denies_unprovisioned_host():
    proc=subprocess.run([sys.executable,'-ISB',str(HERE/'guest.py')],
                        capture_output=True,timeout=5)
    assert (proc.returncode,proc.stdout,proc.stderr)==(125,b'',b'')
