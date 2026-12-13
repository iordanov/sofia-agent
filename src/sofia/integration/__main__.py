"""CLI: local offline service, JSON calls, and worker health only."""
import argparse
import json
from pathlib import Path
import sys
import signal
from uuid import uuid4
from .config import load_config
from .composition import initialize
from .protocol import decode, fields, MAX_FRAME
from .rpc import serve, call
from .worker_ipc import serve_health, probe
from sofia.infrastructure.linux.__main__ import main as preflight


def _terminate(signum, frame):
    raise SystemExit(0)


def main(argv=None):
    parser=argparse.ArgumentParser(description='Sofia Agent offline integration; API and worker execution disabled')
    sub=parser.add_subparsers(dest='command',required=True)
    sub.add_parser('preflight')
    for command in ('initialize','serve'):
        p=sub.add_parser(command); p.add_argument('--config',required=True,type=Path)
    p=sub.add_parser('call'); p.add_argument('--socket',required=True,type=Path); p.add_argument('--server-uid',required=True,type=int)
    p=sub.add_parser('worker-health'); p.add_argument('--socket',required=True,type=Path); p.add_argument('--group',required=True,type=int); p.add_argument('--agent-uid',required=True,type=int)
    p=sub.add_parser('worker-probe'); p.add_argument('--socket',required=True,type=Path); p.add_argument('--worker-uid',required=True,type=int)
    args=parser.parse_args(argv)
    try:
        if args.command=='preflight':
            preflight(); return 0
        elif args.command=='initialize':
            result=initialize(load_config(args.config))
        elif args.command=='serve':
            signal.signal(signal.SIGTERM,_terminate)
            serve(load_config(args.config)); return 0
        elif args.command=='worker-health':
            signal.signal(signal.SIGTERM,_terminate)
            serve_health(args.socket,args.group,args.agent_uid); return 0
        elif args.command=='worker-probe':
            result=probe(args.socket,args.worker_uid)
        else:
            obj=fields(decode(sys.stdin.buffer.read(MAX_FRAME+1)),('operation','args'))
            result=call(args.socket,args.server_uid,{'version':1,'nonce':uuid4().hex,**obj})
        print(json.dumps(result,ensure_ascii=True,sort_keys=True))
        return 2 if args.command=='call' and not result['ok'] else 0
    except KeyboardInterrupt:
        return 130
    except Exception:
        # Never print raw config, request, paths, database errors, or tracebacks.
        print('Sofia: operation rejected or unavailable; inspect state before retry',file=sys.stderr)
        return 2


if __name__=='__main__':
    raise SystemExit(main())
