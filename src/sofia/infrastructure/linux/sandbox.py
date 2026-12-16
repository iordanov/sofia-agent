"""Experimental worker-only Linux backend, not wired to a production agent.

No shell, no privileged fallback. Trusted admin provisioning of a dedicated worker,
immutable minimal rootfs and sanitized immutable snapshot is mandatory. The cgroup
must be delegated to the worker, not the agent. Only test on a disposable host.
"""
from dataclasses import dataclass
from pathlib import Path
import hashlib
import json
import re
import stat
import os
import selectors
import subprocess
import sys
import time
import uuid
from .filesystem import IsolationError
from .preflight import checks, trusted_path


@dataclass(frozen=True, slots=True)
class WorkerConfig:
    agent_uid: int
    worker_uid: int
    worker_gid: int
    rootfs: Path
    snapshot: Path
    cgroup: Path
    snapshot_sha256: str
    bubblewrap: Path = Path('/usr/bin/bwrap')


@dataclass(frozen=True, slots=True)
class Limits:
    timeout: int
    memory: int
    cpu: int
    output: int
    processes: int
    disk: int

    def __post_init__(self):
        bounds = ((self.timeout, 1, 3600), (self.memory, 16, 16384), (self.cpu, 1, 1000),
                  (self.output, 1, 16*1024*1024), (self.processes, 4, 1024),
                  (self.disk, 4096, 16*1024**3))
        if any(type(x) is not int or not lo <= x <= hi for x, lo, hi in bounds):
            raise IsolationError('Worker limits outside supported bounds')


@dataclass(frozen=True, slots=True)
class Observation:
    status: str
    exit_code: int | None
    output_sha256: str
    output_size: int


# Trusted bootstrap attaches itself before executing ANY sandbox/tool code. The
# only inherited descriptor is cgroup.procs; it is closed before exec. Python
# -I -S, clean env, no project-controlled cwd. PR_SET_NO_NEW_PRIVS is irreversible.
_ATTACH = '''import os,sys,ctypes
fd=int(sys.argv[1])
try:
    if ctypes.CDLL(None,use_errno=True).prctl(38,1,0,0,0)!=0: raise OSError()
    pid=str(os.getpid()).encode()
    if os.write(fd,pid)!=len(pid): raise OSError()
    os.close(fd)
    os.execve(sys.argv[2],sys.argv[2:],{'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
except BaseException:
    os._exit(125)
'''


_TOOLS = frozenset({'make','gmake','ninja','cmake','ctest','meson','pytest','python','python3',
                    'cargo','go','javac','mvn','gradle','wla-z80','wlalink','gcc','g++','clang','clang++'})
_ARG = re.compile(r'[A-Za-z0-9_./=+,:@-]{1,512}\Z', re.ASCII)


def command(config, argv, limits):
    if (type(argv) is not tuple or not 1 <= len(argv) <= 64 or
            not all(type(a) is str and _ARG.fullmatch(a) and '..' not in a.split('/') for a in argv)
            or not argv[0].startswith('/usr/bin/') or argv[0][9:] not in _TOOLS or
            (argv[0][9:] in {'python','python3'} and argv[1:3] != ('-m','pytest'))):
        raise IsolationError('Invalid pinned command')
    return (str(config.bubblewrap), '--unshare-user', '--unshare-pid', '--unshare-net',
            '--unshare-ipc', '--unshare-uts', '--unshare-cgroup', '--disable-userns',
            '--cap-drop', 'ALL', '--new-session', '--die-with-parent', '--clearenv',
            '--ro-bind', str(config.rootfs), '/', '--ro-bind', str(config.snapshot), '/input',
            '--proc', '/proc', '--dev', '/dev', '--size', str(limits.disk), '--tmpfs', '/work',
            '--setenv', 'PATH', '/usr/bin:/bin', '--setenv', 'LANG', 'C', '--setenv', 'LC_ALL', 'C',
            '--setenv', 'HOME', '/work/home', '--setenv', 'TMPDIR', '/work/tmp',
            '--setenv', 'PYTEST_DISABLE_PLUGIN_AUTOLOAD', '1',
            '--chdir', '/work', '--', '/usr/bin/python3', '-I', '-S',
            '/opt/sofia/worker_entry.py', *argv)


def _controls(limits):
    return {'memory.max': str(limits.memory*1024*1024), 'memory.swap.max': '0',
            'memory.oom.group': '1', 'pids.max': str(limits.processes),
            'cpu.max': f'{limits.cpu*1000} 100000'}


def _write(path, value):
    with path.open('w') as stream:
        stream.write(value)


def _empty(job):
    return dict(line.split() for line in (job/'cgroup.events').read_text().splitlines()).get('populated') == '0'


def _natural_exit(job):
    """Only allow accounting lag with no tasks or descendant groups."""
    until = time.monotonic() + 0.250
    while True:
        if (job/'cgroup.procs').read_text().strip() or (job/'cgroup.threads').read_text().strip():
            return False
        if any(p.is_dir() for p in job.iterdir()):
            return False
        state = [s for s in (job/'cgroup.events').read_text().splitlines() if s.startswith('populated ')]
        if state == ['populated 0']:
            return time.monotonic() <= until
        if state != ['populated 1'] or time.monotonic() >= until:
            return False
        time.sleep(0.005)


def _kill_and_confirm(job):
    _write(job/'cgroup.kill', '1')
    until = time.monotonic() + 3
    while not _empty(job):
        if time.monotonic() >= until:
            raise IsolationError('Cgroup cleanup unconfirmed')
        time.sleep(0.02)


def _collect(proc, limits):
    """Bounded streaming; no unbounded communicate() and no raw logs returned."""
    deadline = time.monotonic() + limits.timeout
    digest = hashlib.sha256()
    size = 0
    with selectors.DefaultSelector() as selector:
        selector.register(proc.stdout, selectors.EVENT_READ)
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return Observation('timeout', None, digest.hexdigest(), size)
            for key, _ in selector.select(min(remaining, 0.1)):
                data = os.read(key.fd, min(65536, limits.output - size + 1))
                if not data:
                    selector.unregister(key.fileobj)
                    continue
                if size + len(data) > limits.output:
                    digest.update(data[:limits.output-size])
                    return Observation('output_limit', None, digest.hexdigest(), limits.output)
                digest.update(data)
                size += len(data)
        try:
            code = proc.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            return Observation('timeout', None, digest.hexdigest(), size)
    # Nonzero may be bwrap setup failure, not observed tool failure.
    return Observation('pass' if code == 0 else 'error', code, digest.hexdigest(), size)


def _mounts_below(path):
    # mountinfo uses octal escaping; admin paths are restricted to ASCII simple names.
    prefix = str(path).rstrip('/') + '/'
    return any(line.split()[4].startswith(prefix) for line in Path('/proc/self/mountinfo').read_text().splitlines())


def snapshot_digest(path):
    """Manifest digest of a protected, admin-approved input tree (not secret scanning)."""
    root_stat = path.lstat()
    if not stat.S_ISDIR(root_stat.st_mode) or root_stat.st_uid != 0 or root_stat.st_mode & 0o022:
        raise IsolationError('Untrusted snapshot root')
    count = total = 0
    records = []
    def walk_error(exc):
        raise IsolationError('Snapshot unreadable') from None
    for root, dirs, files in os.walk(path, followlinks=False, onerror=walk_error):
        for name in sorted(dirs + files):
            count += 1
            if count > 10000:
                raise IsolationError('Snapshot entry limit')
            entry = Path(root)/name
            st = entry.lstat()
            if (not re.fullmatch(r'[A-Za-z0-9_-][A-Za-z0-9_.-]{0,254}', name, re.ASCII) or
                    st.st_uid != 0 or st.st_mode & 0o022 or
                    not (stat.S_ISDIR(st.st_mode) if name in dirs else stat.S_ISREG(st.st_mode)) or
                    (name in files and st.st_nlink != 1)):
                raise IsolationError('Untrusted snapshot entry')
            rel = entry.relative_to(path).as_posix()
            if name in dirs:
                records.append((rel, 'dir', st.st_mode & 0o777))
                continue
            total += st.st_size
            if total > 256*1024*1024:
                raise IsolationError('Snapshot byte limit')
            h = hashlib.sha256()
            fd = os.open(entry, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, 'rb') as stream:
                check = os.fstat(stream.fileno())
                if (check.st_dev,check.st_ino,check.st_size) != (st.st_dev,st.st_ino,st.st_size):
                    raise IsolationError('Snapshot identity changed')
                remaining = st.st_size
                while remaining:
                    data = stream.read(min(remaining, 65536))
                    if not data:
                        raise IsolationError('Snapshot truncated')
                    h.update(data)
                    remaining -= len(data)
                if stream.read(1):
                    raise IsolationError('Snapshot grew')
                end = os.fstat(stream.fileno())
                if (end.st_mtime_ns,end.st_ctime_ns,end.st_nlink) != (st.st_mtime_ns,st.st_ctime_ns,1):
                    raise IsolationError('Snapshot changed')
            records.append((rel,'file',st.st_mode & 0o777,st.st_size,h.hexdigest()))
    return hashlib.sha256(json.dumps(sorted(records), separators=(',',':'), ensure_ascii=True).encode()).hexdigest()


class SandboxWorker:
    def __init__(self, config):
        if type(config) is not WorkerConfig:
            raise IsolationError('Worker configuration required')
        self.config = config

    def preflight(self):
        c = self.config
        if any(type(p) is not type(Path()) for p in (c.bubblewrap,c.rootfs,c.snapshot,c.cgroup)):
            raise IsolationError('Absolute configured paths required')
        if not trusted_path(Path(sys.executable).resolve(), directory=False):
            raise IsolationError('Trusted bootstrap interpreter required')
        report = checks(c.agent_uid, c.worker_uid, c.worker_gid, c.bubblewrap, c.rootfs, c.snapshot, c.cgroup)
        if not all(x.ok for x in report):
            raise IsolationError('Worker preflight failed')
        # Never mount the live host or a project-controlled rootfs. Require fixed admin roots.
        for path, base in ((c.rootfs, '/var/lib/sofia/worker-images'), (c.snapshot, '/var/lib/sofia/worker-inputs')):
            if (not path.is_relative_to(Path(base)) or path == Path(base) or
                    any(not part.isascii() or not all(ch.isalnum() or ch in '._-' for ch in part) for part in path.parts[1:]) or _mounts_below(path)):
                raise IsolationError('Unsafe worker mount source')
        if not trusted_path(c.rootfs/'opt/sofia/worker_entry.py', directory=False):
            raise IsolationError('Trusted worker entry missing')
        if not re.fullmatch(r'[0-9a-f]{64}', c.snapshot_sha256) or snapshot_digest(c.snapshot) != c.snapshot_sha256:
            raise IsolationError('Snapshot digest mismatch')
        return report

    def run(self, argv, limits):
        self.preflight()
        if type(limits) is not Limits:
            raise IsolationError('Worker limits required')
        args = command(self.config, argv, limits)
        job = self.config.cgroup / ('sofia-' + uuid.uuid4().hex)
        proc = None
        fd = None
        job.mkdir(mode=0o700)
        try:
            for key, value in _controls(limits).items():
                _write(job/key, value)
                if (job/key).read_text().strip() != value:
                    raise IsolationError('Cgroup limit not confirmed')
            if not (job/'cgroup.kill').is_file() or not _empty(job):
                raise IsolationError('Cgroup kill unavailable or job not empty')
            fd = os.open(job/'cgroup.procs', os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
            interpreter = str(Path(sys.executable).resolve())
            if not trusted_path(interpreter, directory=False):
                raise IsolationError('Trusted bootstrap interpreter required')
            proc = subprocess.Popen((interpreter, '-I', '-S', '-c', _ATTACH, str(fd), *args),
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                cwd='/', env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'}, close_fds=True,
                pass_fds=(fd,), start_new_session=True)
            os.close(fd)
            fd = None
            observation = _collect(proc, limits)
            if observation.status == 'pass' and not _natural_exit(job):
                observation = Observation('error', None, observation.output_sha256, observation.output_size)
            return observation
        finally:
            if fd is not None:
                os.close(fd)
            if proc is not None:
                # Stop the attach process first (no new attachment after wait).
                try:
                    if proc.poll() is None:
                        proc.kill()
                    proc.wait(timeout=3)
                finally:
                    proc.stdout.close()
                    _kill_and_confirm(job)
            elif (job/'cgroup.kill').is_file():
                _kill_and_confirm(job)
            job.rmdir()
