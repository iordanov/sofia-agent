#!/usr/bin/env python3
"""Read-only QEMU ELF and PID1 bus diagnosis; no QEMU or unit starts."""
import argparse
import json
import os
from sofia.integration import vm_acceptance as vm, vm_elf, vm_systemd_read
from sofia.integration.protocol import ProtocolError


def qemu_review(expected):
    fd=os.open(vm.QEMU,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        vm.verify_qemu_fd(fd,expected)
        size=os.fstat(fd).st_size
        if size>vm_elf.MAX_ELF:raise ProtocolError('QEMU ELF too large for parser')
        raw=os.pread(fd,size+1,0)
        if vm._sha(raw)!=expected or len(raw)!=size:raise ProtocolError('QEMU changed during read')
        result={'candidate_matches_expected_digest':True,'elf_review_complete':False,
                'independently_approved':False,'runtime_dependency_closure_verified':False}
        try:obj=vm_elf.inspect_elf(raw)
        except ProtocolError:pass
        else:result.update({'elf_review_complete':True,'interpreter':obj.interpreter,'direct_needed':list(obj.needed)})
        vm.verify_qemu_fd(fd,expected)
        return result
    finally:os.close(fd)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--qemu-sha256',required=True);p.add_argument('--check-pid1-bus',action='store_true');a=p.parse_args(argv)
    if os.getuid()!=os.geteuid() or os.geteuid()==0:raise ProtocolError('Nonroot diagnostic required')
    try:q=qemu_review(a.qemu_sha256)
    except (OSError,ProtocolError):q={'candidate_matches_expected_digest':False,'elf_review_complete':False,'independently_approved':False,'runtime_dependency_closure_verified':False}
    b={'pid1_owner_observed':False,'unit_verified':False}
    if a.check_pid1_bus:
        try:b=vm_systemd_read.BusReader().identity()
        except (OSError,ProtocolError):pass
    print(json.dumps({'qemu':q,'manager':b,'boot_verified':False,'vm_started':False,'mount_performed':False,'live_enabled':False,'execution_enabled':False},indent=2,sort_keys=True))
    return 0


if __name__=='__main__':raise SystemExit(main())
