"""Independent child watchdog for the OFFLINE receiver, no process launch.

Only an already started, unreaped direct child owned by the trusted caller may
be supervised. A pidfd pins signal identity. No mounts, foreign PID lookup,
process-group kill, automatic retry or proof of global resource cleanup.
"""
import os
import re
import signal
import subprocess
from .protocol import ProtocolError, nonce
from .handoff_journal import HandoffJournal


def supervise_child(child, journal, plan_digest, challenge, *, seconds=30):
    if (type(child) is not subprocess.Popen or type(journal) is not HandoffJournal or
            type(seconds) is not int or not 1<=seconds<=120 or os.getuid()!=os.geteuid() or os.geteuid()==0):
        raise ProtocolError('Offline child watchdog only')
    if type(plan_digest) is not str or not re.fullmatch('[0-9a-f]{64}',plan_digest):
        raise ProtocolError('Exact supervised plan required')
    nonce(challenge)
    # Trusted single-owner caller: no concurrent wait/reap or child object mutation.
    timed_out = False
    if child.poll() is None:
        pidfd = os.pidfd_open(child.pid)
        try:
            try:
                child.wait(timeout=seconds)
            except subprocess.TimeoutExpired:
                timed_out = True
                try:
                    signal.pidfd_send_signal(pidfd, signal.SIGKILL)
                except ProcessLookupError:
                    pass  # child exited between timeout and signal
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    return {'status':'QUARANTINE_REQUIRED','child_reaped':False,
                            'execution_enabled':False}
        finally:
            os.close(pidfd)
    observed = journal.recover(expected=(plan_digest,challenge,child.pid))
    clean = child.returncode==0 and not timed_out and observed['cleanup_confirmed']
    return {'status':'OFFLINE_CHILD_CLOSED' if clean else 'QUARANTINE_REQUIRED',
            'child_reaped':True,'timed_out':timed_out,'journal':observed,
            'execution_enabled':False}
