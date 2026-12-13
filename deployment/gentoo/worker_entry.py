#!/usr/bin/python3
"""Install inside audited rootfs at /opt/sofia/worker_entry.py (root:root 0755)."""
import os
import shutil
import sys


def main():
    os.mkdir('/work/home', 0o700)
    os.mkdir('/work/tmp', 0o700)
    shutil.copytree('/input', '/work/project', symlinks=False)
    # Snapshot files are read-only to host; the private copy is writable by worker.
    for root, dirs, files in os.walk('/work/project'):
        os.chmod(root, 0o700)
        for name in files:
            p = os.path.join(root, name)
            os.chmod(p, 0o700 if os.stat(p).st_mode & 0o111 else 0o600)
    os.chdir('/work/project')
    os.execve(sys.argv[1], sys.argv[1:], dict(os.environ))

if __name__ == '__main__':
    main()
