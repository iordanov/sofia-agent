"""Nonroot r6 checks. No QEMU command or VM authorization path."""
import argparse
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import select
from sofia.infrastructure.linux.sealed_tree import _stamp
import stat
import subprocess
import sys
import time

from sofia.integration import vm_cgroup as cg
from sofia.integration.vm_systemd_read import BusReader
from sofia.integration.vm_acceptance import QEMU, verify_qemu_fd, MAX_SERIAL
from sofia.integration.vm_boot_review_r4 import QEMU_PIN
from sofia.integration.vm_abi_r4 import compare_samples, REGS
from sofia.integration.protocol import ProtocolError

ARCHIVE = "b49f0908fa057b7ce50d034f76357be023e8bf65caa5c4ee84873925f7a839c7"
TERMS = ["dumb", "vt100", "linux", "xterm", "xterm-256color"]
PROPS = ["MemoryMax=2147483648", "MemorySwapMax=0", "TasksMax=128",
         "CPUQuota=200%", "CPUQuotaPeriodSec=100ms", "RuntimeMaxSec=4s",
         "TimeoutStartSec=5s", "TimeoutStopSec=2s", "KillMode=control-group",
         "SendSIGKILL=yes", "Restart=no", "NoNewPrivileges=yes", "Delegate=no",
         "RestrictAddressFamilies=AF_UNIX", "LimitCORE=0"]
CHILD = """import os,signal,time
if not os.getuid() or not os.geteuid(): raise SystemExit(125)
signal.signal(signal.SIGTERM,lambda *_:os.write(1,b'TERM\\n'))
print(os.getpid(),os.environ['INVOCATION_ID'],flush=True)
time.sleep(10)
raise SystemExit(99)
"""


def check(value, msg):
    if not value:
        raise ProtocolError(msg)


def serial(raw):
    """Strict isolated diagnostic records, not proof of guest identity or shutdown."""
    check(type(raw) is bytes and 0 < len(raw) <= MAX_SERIAL and raw.endswith(b"\n"), "capture")
    lines = raw.replace(b"\r\n", b"\n")[:-1].split(b"\n")
    check(len(lines)==8, "record count")
    samples=[]
    for index,line in enumerate(lines[:2]):
        match=re.fullmatch(rb"R5 CPU ([01])"+rb" ([0-9a-f]{8})"*5,line)
        check(match and int(match[1])==index,"CPU order")
        samples.append(dict(vcpu=index,**dict(zip(REGS,[int(s,16) for s in match.groups()[1:]]))))
    model=compare_samples(samples)
    for i in range(5):
        check(lines[i+2]==f"R5 PROBE {i} 0".encode(),"incomplete diagnostics")
    check(lines[7]==b"R5 DIAGNOSTIC END 0","guest failure")
    return dict(samples=samples, model=model, terms=TERMS, attested=False)


def file_digest(path):
    path=Path(path).resolve(strict=True)
    check(path.is_relative_to("/usr") or path.is_relative_to("/lib64"),"unexpected host path")
    for item in (path,*path.parents):
        meta=item.stat()
        check(meta.st_uid==0 and not meta.st_mode & 0o022,"unsafe host path")
    check(stat.S_ISREG(path.stat().st_mode) and 0<path.stat().st_size<=256*1024**2,"host file")
    fsize=path.stat().st_size
    with path.open("rb") as f:
        before=os.fstat(f.fileno())
        h=sha256()
        for block in iter(lambda:f.read(262144),b""):
            h.update(block)
        after=os.fstat(f.fileno())
    check(_stamp(before)==_stamp(after)==_stamp(path.stat()) and before.st_size==fsize,"host file changed")
    return h.hexdigest()


def inventory():
    fd=os.open(QEMU,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        verify_qemu_fd(fd,QEMU_PIN)
    finally:
        os.close(fd)
    tool="/usr/bin/lddtree"
    result={"qemu":QEMU_PIN,"lddtree":file_digest(tool)}
    cmd=subprocess.run([tool,"-l",QEMU],env={"PATH":"/usr/bin:/bin","LC_ALL":"C",
                       "PYTHONDONTWRITEBYTECODE":"1"},capture_output=True,timeout=30,check=True)
    paths=cmd.stdout.decode("ascii").splitlines()
    check(not cmd.stderr and QEMU in paths and 1<len(paths)<1024 and all(
        p.startswith("/") for p in paths),"incomplete lddtree")
    result["elf"]={p:file_digest(p) for p in sorted(set(paths))}
    check(result["elf"][QEMU]==QEMU_PIN,"changed executable")
    result["firmware"]={str(p):file_digest(p) for folder in ("qemu","seabios","ipxe")
        for p in sorted((Path("/usr/share")/folder).glob("*"))
        if p.is_file() and p.suffix in (".bin",".rom",".fd")}
    return result


def manager(unit,*props):
    args=["/usr/bin/systemctl","--user","show",unit,"--no-pager"]
    result=subprocess.run(args+["--property="+p for p in props],text=True,
                          capture_output=True,timeout=2,check=True)
    fields=dict(line.split("=",1) for line in result.stdout.splitlines())
    check(set(fields)==set(props),"systemd property mismatch")
    return fields


def service_check():
    """Only a short disposable user service. No shell, sudo, VM or cgroup writes."""
    unit="sofia-r6-check-"+secrets.token_hex(12)+".service"
    args=["/usr/bin/systemd-run","--user","--wait","--pipe","--collect","--quiet",
          "--service-type=exec","--unit="+unit]+["--property="+p for p in PROPS]
    start=time.monotonic()
    with ExitStack() as stack:
        p=subprocess.Popen(args+[sys.executable,"-I","-B","-S","-c",CHILD],
                           stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0)
        def finish():
            if p.poll() is None:
                try: p.wait(timeout=12)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait(timeout=2)
            p.stdout.close()
            p.stderr.close()
        stack.callback(finish)
        check(select.select([p.stdout],[],[],8)[0],"service startup timeout")
        msg=p.stdout.readline(128)
        if not msg:
            _,err=p.communicate(timeout=3)
            raise ProtocolError("service refused: "+err.decode(errors="replace")[:240])
        match=re.fullmatch(rb"([1-9][0-9]*) ([a-f0-9]{32})\n",msg)
        check(match,"unexpected service greeting")
        pid=int(match[1])
        inv=match[2].decode()
        pidfd=os.pidfd_open(pid)
        stack.callback(os.close,pidfd)
        fields=manager(unit,"MainPID","InvocationID","ControlGroup","ActiveState","KillMode",
                       "RuntimeMaxUSec","TimeoutStopUSec","NoNewPrivileges","Delegate")
        check(fields["InvocationID"]==inv and fields["MainPID"]==str(pid) and
              fields["ActiveState"]=="active" and fields["KillMode"]=="control-group" and
              fields["RuntimeMaxUSec"]=="4s" and fields["TimeoutStopUSec"]=="2s" and
              fields["NoNewPrivileges"]=="yes" and fields["Delegate"]=="no","unit identity/policy")
        rel=cg.unified_path(Path(f"/proc/{pid}/cgroup").read_bytes())
        check(rel and rel.endswith("/"+unit) and fields["ControlGroup"]=="/"+rel,"group path")
        path=Path("/sys/fs/cgroup")/rel
        fd=os.open(path,os.O_DIRECTORY|os.O_NOFOLLOW|os.O_RDONLY)
        stack.callback(os.close,fd)
        snapshot=cg.observe(fd)
        check(snapshot.limits_ok() and snapshot.populated and not snapshot.frozen and
              snapshot.pids==(pid,),"effective limits or membership")
        check(select.select([p.stdout],[],[],7)[0] and p.stdout.readline(16)==b"TERM\n","TERM missing")
        observed=manager(unit,"InvocationID","Result")
        check(observed=={"InvocationID":inv,"Result":"timeout"},"manager timeout unconfirmed")
        stdout,stderr=p.communicate(timeout=6)
        check(not stdout and p.returncode!=0 and select.select([pidfd],[],[],0)[0],"exit unconfirmed")
        for _ in range(40):
            if not path.exists(): break
            time.sleep(.05)
        try:
            path.lstat()
        except FileNotFoundError:
            pass
        else:
            raise ProtocolError("service cgroup retained")
        try:
            cg._read(fd,"cgroup.events")
        except (FileNotFoundError,NotADirectoryError):
            pass
        else:
            raise ProtocolError("pinned cgroup events still readable")
        return dict(unit=unit,invocation=inv,elapsed_ms=round((time.monotonic()-start)*1000),
                    user_service_limits=True,timeout_observed=True,child_exited=True,
                    test_group_removed=True,vm_cleanup_verified=False)


def attempt(fn):
    try:
        return fn()
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError,KeyError) as exc:
        return {"error":type(exc).__name__+": "+str(exc)[:280]}


def accounts():
    ids={}
    for user in ("sofia-vm","sofia-supervisor"):
        try: ids[user]=pwd.getpwnam(user).pw_uid
        except KeyError: ids[user]=None
    return ids


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--service-test",action="store_true")
    parser.add_argument("review",type=Path)
    args=parser.parse_args()
    check(os.getuid()!=0 and os.geteuid()!=0,"nonroot only")
    report=json.loads(args.review.read_bytes())
    check(report["archive"]["sha256"]==ARCHIVE and report["repeat_equal"] is True and
          report["vm_started"] is False and report["image_written"] is False,"r5 mismatch")
    host=attempt(inventory)
    bus=attempt(lambda:BusReader().identity())
    identities=attempt(accounts)
    service=attempt(service_check) if args.service_test else {"skipped":True}
    print(json.dumps(dict(host=host,system_manager=bus,accounts=identities,test=service,
         vm_started=False,boot_authorized=False,service_limits_verified=False,
         independent_review=False,live_enabled=False),sort_keys=True))


if __name__=="__main__":
    main()
