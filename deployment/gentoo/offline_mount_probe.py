#!/usr/bin/env python3
"""Non-root, read-only host diagnostic. Never configures devices or mounts."""
import json
import os
import sys
from sofia.infrastructure.linux import mount_inspection as m
from sofia.infrastructure.linux.filesystem import IsolationError
from sofia.infrastructure.linux.romfs_image import build_romfs
from sofia.infrastructure.linux.sealed_tree import seal_snapshot_files


def main():
    if os.geteuid()==0:
        print('Run as an ordinary user.',file=sys.stderr)
        return 2
    try:
        with open('/proc/thread-self/ns/mnt','rb') as ns,open('/proc/thread-self/mountinfo','rb') as info:
            identity=m.namespace_id(ns.fileno());rows=m._mountinfo()
            if m.mount_id(info.fileno()) not in rows:
                raise IsolationError('FD mount not found')
            try:m.verify_namespace(identity,identity,rows)
            except IsolationError:pass
            else:raise IsolationError('Origin namespace not rejected')
        with seal_snapshot_files({'fixture.txt':b'offline\n'}) as tree,build_romfs(tree) as image:
            d=image.verify(tree);fd=image.duplicate_verified(tree,d['sha256'])
            try:m.verify_image_fd(fd,tree,d['sha256'],d['bytes'])
            finally:os.close(fd)
        print(json.dumps({'namespace_identity_readable':True,'fd_mount_id_readable':True,
            'origin_namespace_rejected':True,'sealed_image_verified':True,
            'loop_control_present':os.path.exists('/dev/loop-control'),
            'mount_performed':False,'execution_enabled':False},sort_keys=True))
        return 0
    except (OSError,IsolationError,AttributeError):
        print('Offline mount diagnostic unavailable.',file=sys.stderr);return 2


if __name__=='__main__':
    raise SystemExit(main())
