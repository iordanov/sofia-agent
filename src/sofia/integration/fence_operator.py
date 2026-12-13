"""Manual operator CLI for the isolated OFFLINE acceptance harness only."""
import argparse
import json
import sys
from .fence_ipc import operator_review, operator_approve
from .protocol import ProtocolError


def main(argv=None):
    parser=argparse.ArgumentParser(description='Inspect/confirm exact offline worker proposal; never execute')
    parser.add_argument('socket')
    parser.add_argument('worker_uid',type=int)
    parser.add_argument('project')
    parser.add_argument('fence',type=int)
    parser.add_argument('--approve',action='store_true',help='Manually confirm exact SHA256 in interactive terminal')
    args=parser.parse_args(argv)
    try:
        if args.approve and not (sys.stdin.isatty() and sys.stdout.isatty()):
            raise ProtocolError('Interactive terminal required for approval')
        proposal=operator_review(args.socket,args.worker_uid,args.project,args.fence)
        print(json.dumps(proposal,indent=2,ensure_ascii=True,sort_keys=True))
        if args.approve:
            digest=input('Confirm exact proposal SHA256 (OFFLINE ONLY): ')
            if digest!=proposal['proposal']:
                raise ProtocolError('Confirmation mismatch')
            print(json.dumps(operator_approve(args.socket,args.worker_uid,args.project,args.fence,digest),sort_keys=True))
        return 0
    except (Exception,KeyboardInterrupt):
        print('OFFLINE_APPROVAL_REJECTED',file=sys.stderr)
        return 1


if __name__=='__main__':
    raise SystemExit(main())
