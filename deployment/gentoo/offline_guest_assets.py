#!/usr/bin/env python3
"""Generate a kernel build plan or materialize reviewed guest package files. No boot."""
import argparse
import hashlib
import sys
import os
from pathlib import Path
from sofia.integration.protocol import ProtocolError
from sofia.integration.vm_guest_assets import kernel_build_plan, decode_stage_plan, decode_mapping, candidate_stage_plan, materialize_stage, MAX_SPEC
from sofia.adapters.outbound.development.manifest import canonical
from offline_prepare_vm_runtime import read_file


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__); commands=p.add_subparsers(dest='command',required=True)
    k=commands.add_parser('kernel-plan')
    for name in ('workspace','fragment','fragment-sha256','source-sha256','toolchain-sha256'): k.add_argument('--'+name,required=True)
    k.add_argument('--epoch',required=True,type=int); k.add_argument('--jobs',type=int,default=2)
    i=commands.add_parser('inventory')
    for name in ('inbox','mapping'): i.add_argument('--'+name,required=True,type=Path)
    s=commands.add_parser('stage')
    for name in ('inbox','plan','output'): s.add_argument('--'+name,required=True,type=Path)
    s.add_argument('--plan-sha256',required=True)
    a=p.parse_args(argv)
    if os.getuid()!=os.geteuid() or os.geteuid()==0:
        raise ProtocolError('Nonroot offline asset preparation required')
    if a.command=='kernel-plan':
        fragment=read_file(a.fragment,2*1024**2)
        if hashlib.sha256(fragment).hexdigest()!=a.fragment_sha256:
            raise ProtocolError('Kernel fragment digest mismatch')
        result=kernel_build_plan(a.workspace,a.fragment,a.source_sha256,a.toolchain_sha256,a.epoch,a.jobs,fragment_sha256=a.fragment_sha256)
    elif a.command=='inventory':
        mapping=decode_mapping(read_file(a.mapping,MAX_SPEC))
        src=os.open(a.inbox,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try: result=candidate_stage_plan(src,mapping)
        finally: os.close(src)
        # The canonical candidate has no trailing newline. No approval is implied.
        sys.stdout.write(canonical(result).decode('ascii'))
        return 0
    else:
        spec=decode_stage_plan(read_file(a.plan,MAX_SPEC))
        src=os.open(a.inbox,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            dst=os.open(a.output,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
            try: result=materialize_stage(src,dst,spec,a.plan_sha256)
            finally: os.close(dst)
        finally: os.close(src)
    sys.stdout.write(canonical(result).decode('ascii')+('\n' if a.command=='stage' else ''))
    return 0


if __name__=='__main__': raise SystemExit(main())
