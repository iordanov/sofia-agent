"""One PID-1 child. This build has no issuer of execution grants."""
import os
from pathlib import Path
import sys


class Once:
    def __init__(self):
        self.used = False

    def start(self, check, authorize, launch):
        if self.used:
            raise ValueError('already consumed')
        self.used = True
        check()
        if authorize() is not True:
            return 'LOCKED'
        launch()
        raise RuntimeError('exec returned')


def preflight():
    if (sys.argv != ['/opt/sofia/r7/gate.py'] or not sys.flags.isolated or
            not sys.flags.no_site or not sys.dont_write_bytecode or os.getppid()!=1 or
            os.getuid()!=65534 or os.getgid()!=65534 or os.getgroups()):
        raise ValueError('credentials')
    words = Path('/proc/cmdline').read_text().split()
    if words.count('sofia-r7-d4')!=1 or 'sofia-r7-trial' in words:
        raise ValueError('profile')
    sys.path[:0]=['/opt/sofia/r7','/opt/sofia/src']
    from identity import check_guest
    import worker
    import json
    from hashlib import sha256
    check_guest()
    worker.SandboxWorker(worker.CONFIG).preflight()
    pins=json.loads(Path('/etc/sofia/d4.json').read_bytes())
    if (worker.snapshot_digest(worker.ROOT)!=pins['rootfs'] or
            sha256((worker.ROOT/'usr/bin/make').read_bytes()).hexdigest()!=pins['executable'] or
            sha256(Path('/usr/bin/bwrap').read_bytes()).hexdigest()!=pins['bwrap']):
        raise ValueError('tool profile')


def authorize():
    return False


def launch():
    py='/usr/bin/python3'
    os.execve(py,[py,'-ISB','/opt/sofia/r7/guest.py'],{'LC_ALL':'C','TZ':'UTC','HOME':'/'})


if __name__=='__main__':
    try:
        result=Once().start(preflight,authorize,launch)
        print('R7 D4 PREFLIGHT',result,flush=True)
    except Exception as exc:
        print('R7 D4 DENIED',type(exc).__name__,flush=True)
        sys.exit(125)
