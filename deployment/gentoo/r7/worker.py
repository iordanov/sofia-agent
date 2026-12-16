"""One fixed synthetic guest job. No network listener or production dispatcher.

The trusted guest provisioner supplies the job digest independently of the
request and must attest the immutable guest image and one-shot service first.
An offline admission receipt is never an execution grant.
"""
import os
import stat
import threading
import time
from pathlib import Path

from sofia.domain import Digest, ResourceLimits
from sofia.adapters.outbound.development.manifest import canonical, encode_snapshot
from sofia.integration.job_contract import JobBinding, verify_inputs, sandbox_manifest, toolchain_manifest
from sofia.integration.protocol import ProtocolError, decode, fields, integer
from sofia.infrastructure.linux.sandbox import Limits, Observation, SandboxWorker, WorkerConfig, snapshot_digest
from sofia.infrastructure.linux.filesystem import IsolationError

ARGV = ('/usr/bin/make', '-rR', '-s', '-f', 'Makefile', 'check')
EXPECTED = b'SOFIA-R7-OK\n'
MAKEFILE = b'$(info SOFIA-R7-OK)\n.PHONY: check\ncheck: ;\n'
SNAPSHOT = encode_snapshot({'Makefile': MAKEFILE})
TREE = Digest.of(canonical([['Makefile', 'file', 0o444, len(MAKEFILE), Digest.of(MAKEFILE).value]])).value
BOUNDS = (12, 256, 100, 4096, 16, 32 * 1024**2)
SANDBOX = sandbox_manifest(ResourceLimits(*BOUNDS))
ROOT = Path('/var/lib/sofia/worker-images/r7')
INPUT = Path('/var/lib/sofia/worker-inputs/r7')
GROUP = Path('/sys/fs/cgroup/sofia-worker')
CONFIG = WorkerConfig(65533, 65534, 65534, ROOT, INPUT, GROUP, TREE)


def check(ok, error):
    if not ok:
        raise ProtocolError(error)


def validate_request(raw, approved, rootfs, executable, now):
    check(type(approved) is Digest and type(rootfs) is Digest and type(executable) is Digest,
          'independent pins required')
    job = JobBinding(raw)
    check(job.digest == approved, 'job digest')
    d = job.data
    check(d['kind']=='build' and d['profile']=='r7-check' and d['argv']==list(ARGV)
          and d['limits']==list(BOUNDS) and d['dependencies']==[], 'profile')
    integer(now,1,2**63-1)
    check(now+BOUNDS[0] < d['expires'] <= now+900, 'job lifetime')
    verify_inputs(job, SNAPSHOT, toolchain_manifest(ARGV,rootfs,executable), SANDBOX)
    return job


def result(job, obs):
    check(type(obs) is Observation and obs.status in ('pass','error','timeout','output_limit'), 'observation')
    size = integer(obs.output_size,0,BOUNDS[3])
    code = obs.exit_code
    if code is not None:
        integer(code,-255,255)
    if obs.status == 'pass':
        check(code == 0 and size == len(EXPECTED) and obs.output_sha256 == Digest.of(EXPECTED).value,
              'unexpected output')
    elif obs.status in ('timeout','output_limit'):
        check(code is None and (obs.status!='output_limit' or size==BOUNDS[3]), 'limit result')
    else:
        check(code != 0, 'error status')
    return canonical(dict(version=1, job=job.digest.value, fence=job.data['fence'],
                          status=obs.status, code=code, size=size, sha256=Digest(obs.output_sha256).value,
                          production_enabled=False))


def validate_result(raw, job):
    d = fields(decode(raw),('version','job','fence','status','code','size','sha256','production_enabled'))
    obs = Observation(d['status'],d['code'],d['sha256'],d['size'])
    check(result(job,obs)==raw,'result mismatch')
    return obs


class GuestTrial:
    """One use per instance. The caller must enforce one instance per guest boot."""
    def __init__(self, approved, rootfs, executable):
        self._pins = (approved,rootfs,executable)
        self._lock = threading.Lock()
        self._spent = False

    def submit(self, raw):
        with self._lock:
            check(not self._spent,'trial spent')
            self._spent = True
        job = validate_request(raw,*self._pins,int(time.time()))
        check(os.getuid()==os.geteuid()==65534 and os.getgid()==os.getegid()==65534
              and not os.getgroups() and os.getppid()==1,'guest identity')
        worker = SandboxWorker(CONFIG)
        try:
            worker.preflight()
            binary = ROOT/'usr/bin/make'
            info = binary.lstat()
            check(snapshot_digest(ROOT)==self._pins[1].value,"rootfs mismatch")
            check(stat.S_ISREG(info.st_mode) and info.st_uid==0 and not info.st_mode & 0o6022
                  and 0 < info.st_size <= 16*1024**2 and Digest.of(binary.read_bytes())==self._pins[2],
                  'tool mismatch')
            check(int(time.time())+BOUNDS[0] < job.data['expires'],'expired')
            obs = worker.run(ARGV,Limits(*BOUNDS))
        except (OSError,IsolationError,TimeoutError) as exc:
            raise ProtocolError('worker isolation or cleanup unconfirmed') from exc
        return result(job,obs)
