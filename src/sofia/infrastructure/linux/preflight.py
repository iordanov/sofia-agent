"""Read-only capability diagnostics; a successful report is not isolation attestation."""
from dataclasses import dataclass
import os
from pathlib import Path
import platform
import stat
import sys


@dataclass(frozen=True, slots=True)
class Check:
    name: str
    ok: bool


def trusted_path(path, *, directory):
    """Require root-owned non-writable, non-symlink components. Admin audits contents."""
    p = Path(path)
    if not p.is_absolute() or '..' in p.parts:
        return False
    try:
        for part in (p, *p.parents):
            s = part.lstat()
            if s.st_uid != 0 or s.st_mode & 0o022 or stat.S_ISLNK(s.st_mode):
                return False
            if part != p or directory:
                if not stat.S_ISDIR(s.st_mode):
                    return False
            elif not stat.S_ISREG(s.st_mode) or s.st_mode & (stat.S_ISUID | stat.S_ISGID) or not s.st_mode & 0o111:
                return False
        return True
    except OSError:
        return False


def status():
    """Minimal non-secret system facts; no env, hostname, usernames or process list."""
    return {'kernel': platform.release(), 'architecture': platform.machine(),
            'python': platform.python_version(), 'system': platform.system(),
            'cpu_count': os.cpu_count() or 0}


def checks(agent_uid, worker_uid, worker_gid, bwrap, rootfs, snapshot, cgroup):
    cg = Path(cgroup)
    try:
        controllers = set((cg / 'cgroup.subtree_control').read_text().split())
        mounts = Path('/proc/self/mountinfo').read_text().splitlines()
        real_cgroup = any(line.split(' - ',1)[0].split()[4] == '/sys/fs/cgroup' and
                          line.split(' - ',1)[1].split()[0] == 'cgroup2' for line in mounts)
        delegated = (real_cgroup and cg.is_absolute() and cg == cg.resolve() and cg.is_dir() and not cg.is_symlink() and os.access(cg, os.W_OK) and
                     {'cpu', 'memory', 'pids'} <= controllers and
                     cg.resolve().is_relative_to(Path('/sys/fs/cgroup')) and
                     cg.resolve() != Path('/sys/fs/cgroup'))
    except (OSError, ValueError):
        delegated = False
    return (Check('linux', platform.system() == 'Linux'),
            Check('python_3_11_or_newer', sys.version_info >= (3, 11)),
            Check('separate_nonroot_worker', type(agent_uid) is int and type(worker_uid) is int and
                  type(worker_gid) is int and agent_uid > 0 and worker_uid > 0 and worker_gid > 0 and
                  agent_uid != worker_uid and os.getuid() == os.geteuid() == worker_uid and
                  os.getgid() == os.getegid() == worker_gid and 0 not in os.getgroups()),
            Check('bubblewrap_trusted', trusted_path(bwrap, directory=False)),
            Check('rootfs_trusted', trusted_path(rootfs, directory=True) and str(rootfs) != '/'),
            Check('snapshot_trusted', trusted_path(snapshot, directory=True) and str(snapshot) != '/'),
            Check('cgroup_v2_delegated', delegated))
