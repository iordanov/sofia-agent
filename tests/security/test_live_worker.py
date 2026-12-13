"""Optional disposable-VM acceptance probes; never run by default.
Requires admin-owned immutable image/snapshot and delegated cgroup, documented
in deployment/gentoo/README.md. No network traffic or real project data.
"""
import hashlib
import os
from pathlib import Path
import pytest
from sofia.infrastructure.linux.sandbox import WorkerConfig, Limits, SandboxWorker, snapshot_digest

pytestmark = pytest.mark.skipif(os.environ.get('SOFIA_ISOLATION_VM')!='1',
    reason='Live sandbox requires explicitly provisioned disposable VM')


@pytest.fixture
def worker(monkeypatch):
    if os.geteuid()==0:
        pytest.fail('Never run live worker tests as root')
    rootfs=Path(os.environ['SOFIA_VM_ROOTFS']); snapshot=Path(os.environ['SOFIA_VM_SNAPSHOT'])
    cgroup=Path(os.environ['SOFIA_VM_CGROUP']); agent=int(os.environ['SOFIA_VM_AGENT_UID'])
    # No real project input. Compare exact synthetic probe bytes, no other entries.
    source=Path(__file__).resolve().parents[2]/'deployment/gentoo/worker_probe.py'
    assert sorted(p.name for p in snapshot.iterdir())==['worker_probe.py']
    assert (snapshot/'worker_probe.py').read_bytes()==source.read_bytes()
    assert Path('/run/sofia-test-host-canary').is_file(), 'Admin must create synthetic host canary'
    monkeypatch.setenv('SOFIA_TEST_SECRET','synthetic-only-canary')
    return SandboxWorker(WorkerConfig(agent,os.getuid(),os.getgid(),rootfs,snapshot,cgroup,snapshot_digest(snapshot)))


def run(worker,name,timeout=10,output=16384):
    return worker.run(('/usr/bin/python3','-m','pytest','-q','-s','-p','no:cacheprovider','worker_probe.py','-k',name),
        Limits(timeout,256,100,output,32,32*1024*1024))


def test_live_visibility(worker):
    assert run(worker,'visibility').status=='pass'


def test_live_timeout_and_descendants(worker):
    obs=run(worker,'timeout_descendant',timeout=5)
    assert obs.status=='timeout'
    # Exact marker ensures the fixture was reached, not only slow setup.
    assert obs.output_sha256==hashlib.sha256(b'SOFIA_PROBE_READY\n').hexdigest()


def test_live_output_limit(worker):
    obs=run(worker,'output_limit',output=1024)
    assert obs.status=='output_limit' and obs.output_size==1024
    assert obs.output_sha256==hashlib.sha256(b'X'*1024).hexdigest()
