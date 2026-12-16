"""Read-only guest startup gate. No delegation changes."""
import os
from pathlib import Path


def validate(status, membership, controllers, parent, launcher, pid):
    fields = dict(line.split(':',1) for line in status.splitlines() if ':' in line)
    if any(fields[k].split()!=['65534']*4 for k in ('Uid','Gid')):
        raise ValueError('worker credentials')
    if fields['Groups'].strip() or any(int(fields[k],16) for k in ('CapInh','CapPrm','CapEff','CapAmb')):
        raise ValueError('worker privileges')
    if (membership.splitlines()!=['0::/sofia-worker/launcher'] or parent.strip()
            or launcher.split()!=[str(pid)] or set(controllers.split())!={'cpu','memory','pids'}):
        raise ValueError('worker delegation')


def check_guest():
    root = Path('/sys/fs/cgroup/sofia-worker')
    if root.resolve(strict=True)!=root or root.stat().st_uid!=65534:
        raise ValueError('worker cgroup')
    validate(Path('/proc/self/status').read_text(),Path('/proc/self/cgroup').read_text(),
             (root/'cgroup.subtree_control').read_text(),(root/'cgroup.procs').read_text(),
             (root/'launcher/cgroup.procs').read_text(),os.getpid())
