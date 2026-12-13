#!/usr/bin/env python3
"""Explicitly gated synthetic-only privileged reference in a disposable guest.

No listener, arbitrary commands, project images, worker service or production
mounts. An external trusted VM launcher must provide a connected Unix socket,
private root ticket and whole-VM watchdog. Never run on tron or monix.
"""
from contextlib import ExitStack
import os
import socket
import sys
from sofia.infrastructure.linux import mount_inspection as inspect
from sofia.infrastructure.linux.filesystem import IsolationError
from sofia.infrastructure.linux.fd_transport import remaining
from sofia.integration.mount_provisioner import InspectionReport
from sofia.integration.vm_provisioning import fixtures, receive_images, verify_receipt
from sofia.integration.vm_provisioning_journal import guest_lock, load_ticket, guest_journal
from sofia.integration.protocol import decode, ProtocolError
import vm_mount_probe as vm

OPT_IN='--disposable-vm-fd-synthetic-only'


def _gate(argv):
    if (len(argv)!=2 or argv[0]!=OPT_IN or not argv[1].isascii() or not argv[1].isdigit() or
            len(argv[1])>7 or not 3<=int(argv[1])<=1048575 or os.environ.get('SOFIA_FD_MOUNT_VM')!='1'):
        raise IsolationError('VM FD provisioner disabled')
    vm._gate([vm.OPT_IN])
    return int(argv[1])


def provision(plan,fds,trees,end):
    """Privileged, only called after independent fixture regeneration + release.

    Application lock prevents competing cooperating sessions. Atomic LOOP_CONFIGURE
    rejects a raced allocation; no retry or detach of a foreign device. Guest
    admin must exclude all other privileged device/mount users.
    """
    remaining(end)
    # Defense in depth: no arbitrary caller-provided plans or image contents.
    from sofia.integration.fd_handoff import _verify
    with fixtures() as (expected,expected_trees,_):
        if plan.raw!=expected.raw:raise IsolationError('Only exact synthetic plan accepted')
        _verify(expected,fds,expected_trees,end)
    vm._check_staging()
    kernel=vm.Kernel()
    with ExitStack() as stack:
        origin=os.open('/proc/thread-self/ns/mnt',os.O_RDONLY|os.O_CLOEXEC);stack.callback(os.close,origin)
        before=inspect.namespace_id(origin)
        kernel.new_namespace()
        ns=os.open('/proc/thread-self/ns/mnt',os.O_RDONLY|os.O_CLOEXEC);stack.callback(os.close,ns)
        current=inspect.namespace_id(ns)
        if before==current:raise IsolationError('Namespace separation failed')
        kernel.private()
        inspect.verify_namespace(before,current,inspect._mountinfo())
        vm._check_staging()
        resources=vm.Resources(kernel)
        try:
            for spec,fd in zip(plan.specifications,fds):
                remaining(end)
                target,digest,size,_=spec
                handle=vm._open_loop(fd,size,digest);resources.loops.append(handle)
                if len({h.device for h in resources.loops})!=len(resources.loops):
                    raise IsolationError('Repeated loop device')
                with open('/proc/thread-self/ns/mnt','rb') as live:
                    if inspect.namespace_id(live.fileno())!=current:raise IsolationError('Namespace changed')
                kernel.mount_romfs(handle.fd,target);resources.mounts.append(target)
                root=os.open(target,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC);resources.roots.append(root)
            observed,receipts=inspect.inspect_mounts(origin,plan.specifications,fds,
                      tuple(h.fd for h in resources.loops),tuple(resources.roots),trees)
            if observed!=current:raise IsolationError('Inspection namespace changed')
        finally:
            resources.cleanup()
        inspect.verify_namespace_cleanup(ns,receipts)
        vm._check_staging()
        report=decode(InspectionReport(plan,current,receipts).raw)
        return {'plan':report['plan'],'namespace':report['namespace'],'mounts':report['mounts'],
                'namespace_cleanup_observed':True,'loop_detach_observed':True,'execution_enabled':False}


def main(argv=None):
    try:
        fd=_gate(sys.argv[1:] if argv is None else argv)
        with socket.socket(fileno=fd) as sock, guest_lock() as directory:
            ticket=load_ticket(directory)
            with fixtures() as (plan,trees,_), guest_journal(directory,ticket,plan) as record:
                raw=receive_images(sock,ticket,plan,trees,record,provision)
                verify_receipt(raw,ticket,plan)
        print(raw.decode('ascii'));return 0
    except (OSError,ValueError,IsolationError,EOFError,AttributeError):
        print('VM FD probe refused or cleanup unconfirmed; discard VM.',file=sys.stderr);return 2


if __name__=='__main__':raise SystemExit(main())
