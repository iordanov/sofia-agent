#!/usr/bin/env python3
"""Package pre-reviewed guest runtime assets without launching anything.

Use a private build directory and trusted ancestors; no concurrent writers.
The output /init is still inert. Partial output is not an acceptance record.
"""
import argparse
import os
import stat
from pathlib import Path
from sofia.integration.protocol import ProtocolError
from sofia.integration.vm_acceptance import MAX_BOOT
from sofia.integration.vm_provision_runtime import prepare_runtime, decode_manifest, MAX_MANIFEST
from sofia.adapters.outbound.development.manifest import canonical


def read_file(path, limit):
    pinned=os.open(path,os.O_PATH|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        s=os.fstat(pinned)
        if not stat.S_ISREG(s.st_mode) or not 0<s.st_size<=limit or s.st_nlink!=1 or s.st_uid!=os.geteuid() or s.st_mode&0o7022:
            raise ProtocolError('Private trusted regular input required')
        fd=os.open(f'/proc/self/fd/{pinned}',os.O_RDONLY|os.O_NONBLOCK|os.O_CLOEXEC)
        try:
            with os.fdopen(os.dup(fd),'rb') as f:raw=f.read(limit+1)
            a=os.fstat(fd)
            if len(raw)!=s.st_size or (s.st_dev,s.st_ino,s.st_size,s.st_ctime_ns,s.st_mtime_ns)!=(a.st_dev,a.st_ino,a.st_size,a.st_ctime_ns,a.st_mtime_ns):
                raise ProtocolError('Input changed')
            return raw
        finally:os.close(fd)
    finally:os.close(pinned)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('stage','manifest','config-a','config-b','kernel-a','kernel-b','output'):
        p.add_argument('--'+key,type=Path,required=True)
    p.add_argument('--manifest-sha256',required=True)
    a=p.parse_args(argv)
    if os.getuid()!=os.geteuid() or os.geteuid()==0:
        raise ProtocolError('Nonroot offline packaging required')
    raw=read_file(a.manifest,MAX_MANIFEST);m=decode_manifest(raw)
    stage=os.open(a.stage,os.O_RDONLY|os.O_NOFOLLOW|os.O_DIRECTORY|os.O_CLOEXEC)
    try:
        base,report=prepare_runtime(stage,m,a.manifest_sha256,read_file(a.config_a,2*1024**2),read_file(a.config_b,2*1024**2),read_file(a.kernel_a,MAX_BOOT),read_file(a.kernel_b,MAX_BOOT))
    finally:os.close(stage)
    out=os.open(a.output,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        s=os.fstat(out)
        if s.st_uid!=os.geteuid() or stat.S_IMODE(s.st_mode)!=0o700 or os.listdir(out):
            raise ProtocolError('New empty private output directory required')
        for name,data in (('base.cpio',base),('runtime-review.json',canonical(report)+b'\n')):
            fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=out)
            with os.fdopen(fd,'wb') as f:
                f.write(data);f.flush();os.fsync(f.fileno())
        os.fsync(out)
    finally:os.close(out)
    print('OFFLINE_RUNTIME_PACKAGED; boot_verified=false; live_enabled=false; execution_enabled=false')
    return 0


if __name__=='__main__':raise SystemExit(main())
