#!/usr/bin/env python3
"""Read-only/in-memory preparation diagnostic. Never mount or start a process."""
from contextlib import ExitStack
import json
import os
from sofia.infrastructure.linux.mount_inspection import verify_image_fd
from sofia.integration.vm_provisioning import fixtures,make_ticket,VMTicket
from sofia.integration.protocol import ProtocolError


def main():
    if os.getuid()!=os.geteuid() or os.geteuid()==0:
        raise ProtocolError('Normal non-root user required')
    with fixtures() as (plan,trees,images),ExitStack() as stack:
        for tree,image,spec in zip(trees,images,plan.specifications):
            fd=image.duplicate_verified(tree,spec[1]);stack.callback(os.close,fd)
            verify_image_fd(fd,tree,spec[1],spec[2])
        ticket=make_ticket('0'*32,'1'*32,plan,os.geteuid(),30)
        assert VMTicket(ticket.raw)==ticket
        print(json.dumps({'synthetic_plan_verified':True,'image_fds_verified':3,'plan':plan.digest.value,
                          'root_interface_enabled':False,'mount_performed':False,'execution_enabled':False},sort_keys=True))
    return 0


if __name__=='__main__':raise SystemExit(main())
