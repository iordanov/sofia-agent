"""Private offline diagnostic image rehearsal. Never writes or boots the image."""
import argparse
import os
import stat
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from sofia.integration import vm_cgroup as cg
from sofia.integration import vm_offline_r4 as r4
from sofia.integration.vm_candidate_review import check_lists
from sofia.integration.vm_guest_assets import review_stage, canonical
from sofia.integration.vm_runtime import _validated, base_archive, MAX_BASE
from sofia.integration.vm_initramfs import _entry
from sofia.integration.vm_elf import inspect_elf
from sofia.integration.protocol import ProtocolError

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parents[2]


def check(value, error):
    if not value:
        raise ProtocolError(error)


def digest(raw):
    return sha256(raw).hexdigest()


def console(inode):
    # Fixed Linux newc rdev fields. No device is created on the host.
    raw = _entry("dev/console", stat.S_IFCHR | 0o600, b"", inode)
    return raw[:78] + b"0000000500000001" + raw[94:]


def module_data(names):
    check(type(names) is list and len(names) == 62 and
          all(type(n) is str and n.isascii() and n.isidentifier() for n in names)
          and names == sorted(set(names)), "Unexpected module inventory")
    return ("\n".join(names)+"\n").encode("ascii")


def init_pair(a,b):
    check(a == b and 0 < len(a) <= 1024**2, "Init A/B mismatch")
    elf = inspect_elf(a)
    check(elf.kind == 3 and elf.interpreter == "/lib64/ld-linux-x86-64.so.2" and
          elf.needed == ("libc.so.6",) and not elf.soname, "Unexpected init dependencies")
    return digest(a)


def candidate(files, init, names, probe):
    check(digest(base_archive(files)) == r4.BASE, "Unexpected runtime")
    dirs = _validated(files) | {"r5"}
    entries = dict(files)
    entries.update({"init":(0o555,init), "r5/probe.py":(0o444,probe),
                    "r5/modules":(0o444,module_data(names))})
    chunks = []
    for i, path in enumerate(sorted(dirs | entries.keys() | {"dev/console"}),1):
        if path == "dev/console":
            chunks.append(console(i))
        elif path in dirs:
            chunks.append(_entry(path,stat.S_IFDIR | 0o755,b"",i))
        else:
            mode,data = entries[path]
            chunks.append(_entry(path,stat.S_IFREG | mode,data,i))
    chunks.append(_entry("TRAILER!!!",0,b"",len(chunks)+1))
    raw = b"".join(chunks)
    raw += bytes(-len(raw)%512)
    check(len(raw)<=MAX_BASE, "Archive limit")
    return {"bytes":len(raw),"sha256":digest(raw)}


@contextmanager
def directory(path):
    check(path.absolute()==path.resolve(strict=True),"Direct directory required")
    fd=os.open(path,os.O_DIRECTORY|os.O_NOFOLLOW|os.O_RDONLY)
    try:
        yield fd
    finally:
        os.close(fd)


def caller_limits():
    # A user session is not the independent VM service.
    try:
        with directory(Path("/sys/fs/cgroup")) as root, cg.current_group(root) as fd:
            s=cg.observe(fd)
            return dict(observed=True,memory=s.memory,swap=s.swap,tasks=s.tasks,
                        cpu=list(s.cpu),matches_plan=s.limits_ok())
    except (OSError,ValueError,RuntimeError) as err:
        return dict(observed=False,reason=type(err).__name__)


def main():
    parser=argparse.ArgumentParser(allow_abbrev=False)
    for n in ("inbox","kernel","first","second"):
        parser.add_argument(n,type=Path)
    args=parser.parse_args()
    check(os.geteuid()!=0,"Nonroot only")
    raw=(HERE.parent/"v4-candidate.json").read_bytes()
    with directory(args.inbox) as fd, directory(args.kernel) as kfd:
        prior=r4.assess(fd,raw,kernel_fd=kfd,source_root=PROJECT)
        ref=(PROJECT/"docs/validation/v0.11.8-r4/rc1.json").read_bytes()
        check(canonical(prior)+b"\n"==ref,"r4 reference changed")
        spec=check_lists(raw,r4.PLAN)
        files,_,_=review_stage(fd,spec,r4.PLAN)
    a,b=args.first.read_bytes(),args.second.read_bytes()
    init_hash=init_pair(a,b)
    probe=(HERE/"probe.py").read_bytes()
    compile(probe,"/r5/probe.py","exec")
    archive=candidate(files,a,prior["modules"],probe)
    check(archive==candidate(files,b,prior["modules"],probe),"Archive mismatch")
    result=dict(version=1,profile="r5-diagnostic-only",r4_reference=digest(ref),
                kernel=prior["boot_rehearsal"]["assets"]["kernel"],init_sha256=init_hash,
                probe_sha256=digest(probe),archive=archive,repeat_equal=True,
                guest_modules_planned=len(prior["modules"]),caller_cgroup=caller_limits(),
                service_limits_verified=False,vm_started=False,boot_verified=False,
                cpu_verified=False,abi_verified=False,execution_enabled=False,
                live_enabled=False,image_written=False,mount_performed=False)
    print(canonical(result).decode("ascii"))


if __name__=="__main__":
    main()
