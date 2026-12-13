"""Synthetic disposable-VM input. Copy only this file into the admin snapshot.
Never run these probes outside the intended worker namespace.
"""
import os
from pathlib import Path
import subprocess
import sys
import time


def test_visibility():
    assert not Path('/run/sofia-test-host-canary').exists()
    assert 'SOFIA_TEST_SECRET' not in os.environ
    assert not Path('/sys/fs/cgroup/cgroup.controllers').exists()
    mounts = {line.split()[4]:line.split()[5].split(',') for line in Path('/proc/self/mountinfo').read_text().splitlines()}
    assert 'ro' in mounts['/'] and 'ro' in mounts['/input']
    assert os.statvfs('/work').f_blocks * os.statvfs('/work').f_frsize <= 32*1024*1024
    interfaces = {line.split(':',1)[0].strip() for line in Path('/proc/net/dev').read_text().splitlines()[2:]}
    assert interfaces <= {'lo'}
    assert Path('/work/project/worker_probe.py').is_file()
    Path('/work/project/local-result.txt').write_text('synthetic')
    assert not Path('/input/local-result.txt').exists()


def test_timeout_descendant():
    # The outer supervisor must kill the complete cgroup, not only this PID.
    subprocess.Popen([sys.executable,'-I','-S','-c','import time; time.sleep(20)'],start_new_session=True)
    print('SOFIA_PROBE_READY',flush=True)
    time.sleep(20)


def test_output_limit():
    sys.stdout.write('X'*8192)
    sys.stdout.flush()
