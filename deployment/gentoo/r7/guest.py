"""One fixed job from a guest-only, root-provisioned directory; no CLI payload."""
import os
from pathlib import Path
import stat
import sys

BASE = Path('/run/sofia-r7')


def protected(path, directory):
    s = path.lstat()
    valid = stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode) and s.st_nlink == 1
    if not valid or s.st_uid or s.st_mode & 0o6022:
        raise ValueError('provisioning')


def read(name, cap):
    p = BASE / name
    protected(p,False)
    fd = os.open(p,os.O_NOFOLLOW|os.O_RDONLY|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        if not os.path.samestat(p.lstat(),os.fstat(fd)):
            raise ValueError('identity')
        data=f.read(cap+1)
        if not 0 < len(data) <= cap:
            raise ValueError('size')
        return data


def main():
    if (sys.argv != ['/opt/sofia/r7/guest.py'] or not sys.flags.isolated or not sys.flags.no_site
            or not sys.dont_write_bytecode or os.getppid()!=1 or os.getuid()!=65534
            or os.getgid()!=65534 or os.getgroups()):
        return 125
    for p in (Path('/'),Path('/run'),BASE,Path('/opt'),Path('/opt/sofia'),Path('/opt/sofia/r7'),
              Path('/opt/sofia/src')):
        protected(p,True)
    if Path('/proc/cmdline').read_text().split().count('sofia-r7-trial')!=1:
        return 125
    sys.path[:0]=['/opt/sofia/r7','/opt/sofia/src']
    from identity import check_guest
    check_guest()
    from worker import GuestTrial, Digest, decode, fields, canonical, validate_result, JobBinding
    raw=read('request.json',4096)
    pin=read('approval.json',1024)
    d=fields(decode(pin),('job','rootfs','executable'))
    if pin!=canonical(d):
        return 125
    trial=GuestTrial(*(Digest(d[k]) for k in ('job','rootfs','executable')))
    response=trial.submit(raw)
    observation=validate_result(response,JobBinding(raw))
    packet=b'SOFIA-R7 '+response+b'\n'
    if os.write(1,packet)!=len(packet):
        return 125
    return 0 if observation.status=='pass' else 1


if __name__=='__main__':
    try:
        sys.exit(main())
    except Exception:
        sys.exit(125)
