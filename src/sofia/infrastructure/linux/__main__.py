"""Non-invasive Gentoo diagnostics; never starts a worker."""
import json
from pathlib import Path
import os
from .preflight import status, trusted_path
from .filesystem import _open_beneath, IsolationError


def _openat2_available():
    try:
        root_fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            fd = _open_beneath(root_fd, '.')
            os.close(fd)
            return True
        finally:
            os.close(root_fd)
    except (OSError, IsolationError):
        return False


def main():
    root = Path('/sys/fs/cgroup')
    report = status()
    report.update({'nonroot': os.geteuid() != 0,
                   'systemd_runtime': Path('/run/systemd/system').is_dir(),
                   'cgroup_v2': (root / 'cgroup.controllers').is_file(),
                   'openat2': _openat2_available(),
                   'bubblewrap': trusted_path('/usr/bin/bwrap', directory=False),
                   'namespace_handles': {n: Path('/proc/self/ns', n).exists()
                       for n in ('user','mnt','pid','net','ipc','uts','cgroup')},
                   'execution_enabled': False})
    print(json.dumps(report, indent=2, sort_keys=True))

if __name__ == '__main__':
    main()
