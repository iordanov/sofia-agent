"""Reconstruct the successful diagnostic in private storage. Never execute it."""
import argparse
import json
import os
import stat
import sys
from hashlib import sha256
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parents[2]
sys.path[:0] = [str(HERE), str(HERE.parent/'r5'), str(PROJECT/'src')]
import evidence as ev
import review as r5
from sofia.integration.vm_runtime import _validated
from sofia.integration.vm_initramfs import _entry


def digest(b):
    return sha256(b).hexdigest()


def read(p, pin=None, cap=2**20):
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        st = os.fstat(fd)
        ev.require(stat.S_ISREG(st.st_mode) and st.st_size <= cap, str(p))
        data = f.read(cap + 1)
        ev.require(len(data) == st.st_size and os.fstat(fd).st_ctime_ns == st.st_ctime_ns, str(p))
    ev.require(pin is None or digest(data) == pin, 'SHA256 '+p.name)
    return data


def write(folder, name, data):
    with (folder/name).open('xb') as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def backup(base, dest, names):
    folder = base/'r6-timing.7gvkxgtp'
    ev.require(folder.resolve(strict=True) == folder, 'direct evidence directory')
    for name,pin in [('serial.bin',ev.SERIAL), ('result.json',ev.RESULT), ('binding.json',ev.BINDING),
                     ('claim.json',None), ('sofia-vm.log',None), ('sofia-supervisor.log',None)]:
        write(dest,name,read(folder/name,pin))
    result = json.loads(read(dest/'result.json',ev.RESULT))
    binding = json.loads(read(dest/'binding.json',ev.BINDING))
    claim = read(dest/'claim.json',binding['claim'])
    ev.compare(result,binding,json.loads(claim),digest(claim))
    attempt = read(base/'r6-timing-lx1xbr6r.attempt')
    ev.require(json.loads(attempt) == dict(claim=digest(claim),report=str(folder)), 'attempt')
    write(dest,'attempt.json',attempt)
    serial = ev.transcript(read(dest/'serial.bin',ev.SERIAL),names)
    write(dest,'review.json',r5.canonical(serial)+b'\n')
    print('Originale und Bindung OK. 62 Importe, 5 Terminals, SQLite, 6 Statusmeldungen.')


def rebuild(base,dest,first,second):
    specraw = (HERE.parent/'v4-candidate.json').read_bytes()
    with r5.directory(base/'generic-profile-v4-r3.uvxo_nc8/inbox') as fd, r5.directory(base/'kernel-r3') as kfd:
        prior = r5.r4.assess(fd,specraw,kernel_fd=kfd,source_root=PROJECT)
        ref = PROJECT/'docs/validation/v0.11.8-r4/rc1.json'
        ev.require(r5.canonical(prior)+b'\n' == ref.read_bytes(),'r4 changed')
        spec = r5.check_lists(specraw,r5.r4.PLAN)
        files,_,_ = r5.review_stage(fd,spec,r5.r4.PLAN)
    kernel = read(base/'kernel-r3/build-A/arch/x86/boot/bzImage',ev.KERNEL,15045632)
    write(dest,'bzImage',kernel)
    a,b = read(first,ev.INIT),read(second,ev.INIT)
    r5.init_pair(a,b)
    probe = (HERE/'probe.py').read_bytes()
    compile(probe,'/r5/probe.py','exec')
    names = prior['modules']
    expected = dict(bytes=42046976,sha256=ev.IMAGE)
    for init in (a,b):
        ev.require(r5.candidate(files,init,names,probe)==expected,'r6 archive mismatch')
    dirs = _validated(files) | {'r5'}
    entries = dict(files)
    entries.update({'init':(0o555,a), 'r5/probe.py':(0o444,probe),
                    'r5/modules':(0o444,r5.module_data(names))})
    paths = sorted(dirs | entries.keys() | {'dev/console'})
    parts = []
    for i, path in enumerate(paths,1):
        if path == 'dev/console':
            parts.append(r5.console(i))
        elif path in dirs:
            parts.append(_entry(path,stat.S_IFDIR | 0o755,b'',i))
        else:
            mode,data = entries[path]
            parts.append(_entry(path,stat.S_IFREG | mode,data,i))
    raw = b''.join(parts)+_entry('TRAILER!!!',0,b'',len(paths)+1)
    raw += bytes(-len(raw)%512)
    ev.require(digest(raw)==ev.IMAGE and len(raw)==42046976,'newc')
    write(dest,'diagnostic.cpio',raw)
    read(dest/'diagnostic.cpio',ev.IMAGE,42046976)
    print('Kernel, Init A/B und rekonstruiertes newc OK',ev.IMAGE)


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('stage', choices=['backup','rebuild'])
    parser.add_argument('out',type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    st = args.out.lstat()
    ev.require(os.getuid()==os.geteuid()==st.st_uid!=0 and stat.S_ISDIR(st.st_mode)
               and not st.st_mode & 0o077 and args.out.resolve()==args.out,'private path')
    base = Path.home()/'sofia-guest-r3'
    if args.stage=='backup':
        ref = json.loads((PROJECT/'docs/validation/v0.11.8-r4/rc1.json').read_bytes())
        backup(base,args.out,ref['modules'])
    else:
        rebuild(base,args.out,args.out/'init-A',args.out/'init-B')


if __name__ == '__main__':
    main()
