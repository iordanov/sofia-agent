#!/usr/bin/env python3
"""Read-only runtime inventory. Never calls systemctl, QEMU, mount, or cgroup.kill."""
import argparse
import hashlib
import json
import os
import platform
import stat
from pathlib import Path
from sofia.infrastructure.linux.filesystem import IsolationError
from sofia.integration import vm_acceptance as vm, vm_cgroup as cg, vm_runtime as rt
from sofia.integration.protocol import ProtocolError
from sofia.integration.vm_initramfs import overlay, SCRIPTS


def qemu_candidate():
    try:
        candidate=os.open(vm.QEMU,os.O_PATH|os.O_NOFOLLOW|os.O_CLOEXEC)
    except OSError:return {'present':False,'candidate_verified':False}
    fd=None
    try:
        s=os.fstat(candidate)
        if not stat.S_ISREG(s.st_mode) or not 0<s.st_size<=vm.MAX_BOOT:
            return {'present':True,'candidate_verified':False}
        fd=os.open(f'/proc/self/fd/{candidate}',os.O_RDONLY|os.O_CLOEXEC|os.O_NONBLOCK)
        if (os.fstat(fd).st_dev,os.fstat(fd).st_ino)!=(s.st_dev,s.st_ino):raise ProtocolError('QEMU candidate changed')
        h=hashlib.sha256();offset=0
        while offset<s.st_size:
            raw=os.pread(fd,min(65536,s.st_size-offset),offset)
            if not raw:raise ProtocolError('Truncated QEMU candidate')
            h.update(raw);offset+=len(raw)
        digest=vm.verify_qemu_fd(fd,h.hexdigest())
        # Self-computed digest is a candidate inventory, not independent approval.
        return {'present':True,'candidate_verified':True,'sha256':digest,'independently_approved':False}
    except (OSError,ProtocolError):return {'present':True,'candidate_verified':False}
    finally:
        if fd is not None:os.close(fd)
        os.close(candidate)


def cgroup_candidate():
    try:fd=os.open('/sys/fs/cgroup',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    except OSError:return {'readable':False}
    try:
        cg._identity(fd)
        result={'readable':True,'read_only_mount':bool(os.fstatvfs(fd).f_flag&os.ST_RDONLY),
                'dedicated_group_verified':False,'limit_enforcement_verified':False}
        try:
            with cg.current_group(fd) as current:o=cg.observe(current)
            result.update({'snapshot_readable':True,'memory_max':o.memory,'swap_max':o.swap,'pids_max':o.tasks,'cpu_max':list(o.cpu)})
        except (OSError,ProtocolError,IsolationError):result['snapshot_readable']=False
        return result
    except (OSError,ProtocolError,IsolationError):return {'readable':False}
    finally:os.close(fd)


def config_candidate(path):
    if path is None:return None
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        s=os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or not 0<s.st_size<=2*1024*1024:raise ProtocolError('Bounded kernel config required')
        with os.fdopen(os.dup(fd),'rb') as f:raw=f.read(2*1024*1024+1)
        a=os.fstat(fd)
        if len(raw)!=s.st_size or (s.st_size,s.st_ctime_ns,s.st_mtime_ns)!=(a.st_size,a.st_ctime_ns,a.st_mtime_ns):
            raise ProtocolError('Kernel config changed')
        return rt.kernel_config(raw)
    finally:os.close(fd)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--kernel-config',type=Path)
    args=p.parse_args(argv)
    # Inert format fixtures, not a Python runtime, ELF or boot acceptance.
    files={'bin/sh':(0o555,b'\x7fELF inert shell fixture'),'usr/bin/python3':(0o555,b'\x7fELF inert python fixture'),
           'usr/lib/python3.13/os.py':(0o444,b'# fixture'),'usr/lib/python3.13/encodings/__init__.py':(0o444,b'# fixture')}
    raw=rt.base_archive(files)
    if rt.verify_base(raw)!=files:raise ProtocolError('Base fixture verification failed')
    c=vm.contract(b'not-a-kernel',raw,overlay({
        'src/sofia/__init__.py':b'# fixture',**{'deployment/gentoo/'+s:b'# fixture' for s in SCRIPTS}}),'0'*64)
    plan=cg.manager_plan(c)
    # Avoid exposing random per-run contract IDs in stable diagnostics.
    del plan['unit'],plan['contract'],plan['Slice']
    print(json.dumps({'system':platform.system(),'architecture':platform.machine(),'kernel':platform.release(),
        'nonroot':os.geteuid()!=0,'qemu':qemu_candidate(),'systemd_runtime':Path('/run/systemd/system').is_dir(),
        'cgroup_v2':cgroup_candidate(),'kernel_config':config_candidate(args.kernel_config),
        'base_fixture_sha256':hashlib.sha256(raw).hexdigest(),'base_fixture_verified':True,
        'manager_plan':plan,'independent_manager_tested':False,'runtime_dependency_closure_verified':False,
        'boot_assets_real':False,'boot_verified':False,'vm_started':False,'mount_performed':False,
        'live_enabled':False,'execution_enabled':False},indent=2,sort_keys=True))
    return 0


if __name__=='__main__':raise SystemExit(main())
