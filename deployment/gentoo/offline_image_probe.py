#!/usr/bin/env python3
"""Gentoo/VM probe: create and verify inert ROMFS bytes; never mount or execute.

Run from the repository root with PYTHONPATH=src as a normal user.
There is no export path, no filesystem attachment, no external tool invocation.
"""
import fcntl
import json
import os
import platform
from sofia.infrastructure.linux.sealed_tree import seal_snapshot_files, _SEALS
from sofia.infrastructure.linux.romfs_image import build_romfs
from sofia.infrastructure.linux.romfs_verify import verify_romfs


def main():
    if os.getuid()!=os.geteuid() or os.geteuid()==0:
        raise SystemExit('Run the offline image probe as a normal nonroot user')
    with seal_snapshot_files({'src/main.asm':b'ld a,1\n','README.txt':b'Inert VM probe\n'}) as tree:
        with build_romfs(tree) as image:
            record=image.verify(tree)
            fd=image.duplicate_verified(tree,record['sha256'])
            try:
                observed=verify_romfs(fd,tree,record['sha256'])
                result={'kernel':platform.release(),'python':platform.python_version(),
                        'nonroot':True,'image':observed,
                        'kernel_seals_verified':fcntl.fcntl(fd,fcntl.F_GET_SEALS)&_SEALS==_SEALS,
                        'descriptor_read_only':fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY,
                        'mount_performed':False,'execution_enabled':False}
                print(json.dumps(result,indent=2,sort_keys=True))
            finally:os.close(fd)


if __name__=='__main__':
    main()
