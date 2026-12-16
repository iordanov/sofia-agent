"""Non-root Gentoo host preparation. No service activation, mounts or VM."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parents[2]/'src'))
from sofia.integration.vm_elf import inspect_elf
from sofia.integration.protocol import ProtocolError

CFG='7c2fac7df4ee707d2e140cbf13adf0d9221992555942ff63962872550e49edeb'
IMAGE='2757d70403ba6e959b071ccc478a620dfd834da093baf9837dd13f0dda307d76'
REQ='CGROUPS CGROUP_SCHED FAIR_GROUP_SCHED CFS_BANDWIDTH MEMCG SWAP CGROUP_PIDS NAMESPACES USER_NS PID_NS IPC_NS NET_NS UTS_NS TMPFS PROC_FS SYSFS UNIX SECCOMP SERIAL_8250_CONSOLE BLK_DEV_INITRD BINFMT_ELF SMP'.split()


def need(ok,key):
    if not ok:
        raise SystemExit('STOPP '+str(key))


def sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()


def missing(raw):
    lines=set(raw.decode('ascii').splitlines())
    return [k for k in REQ if 'CONFIG_'+k+'=y' not in lines]


def inventory():
    rows={}
    queue=[Path('/usr/bin/bwrap'),Path('/usr/bin/make')]
    seen=set()
    while queue:
        p=queue.pop(0)
        if str(p) in rows:
            continue
        need(len(rows)<64,'ELF inventory limit')
        try:
            t=p.resolve(strict=True)
            st=t.stat()
            need(t.is_relative_to('/usr') and stat.S_ISREG(st.st_mode) and
                 st.st_size<=64*1024**2,'nonstandard tool path '+str(p))
            raw=t.read_bytes()
            row=dict(target=str(t),mode=oct(stat.S_IMODE(st.st_mode)),uid=st.st_uid,
                     sha256=hashlib.sha256(raw).hexdigest())
            rows[str(p)]=row
            obj=inspect_elf(raw)
            row['needed']=obj.needed
            row['interpreter']=obj.interpreter
            for name in obj.needed:
                if name not in seen:
                    seen.add(name)
                    queue.append(Path('/usr/lib64')/name)
        except (OSError,ProtocolError) as e:
            rows.setdefault(str(p),{})['review']=type(e).__name__
    return rows


def build(base,work,config):
    source=base/'source'
    need(source.resolve(strict=True)==source and (source/'Makefile').is_file(),'kernel-r3/source')
    need(not (source/'.config').exists() and not (source/'include/config/auto.conf').exists(),'unclean source')
    need(shutil.disk_usage(work).free>12*1024**3,'free disk space')
    for key in ('MEMCG','CFS_BANDWIDTH'):
        marker=('# CONFIG_'+key+' is not set').encode()
        need(config.count(marker)==1,key)
        config=config.replace(marker,('CONFIG_'+key+'=y').encode())
    need(not missing(config),'kernel profile')
    for name in ('home','tmp'):
        (work/name).mkdir()
    env=dict(PATH='/usr/bin:/bin',LC_ALL='C',TZ='UTC',HOME=str(work/'home'),TMPDIR=str(work/'tmp'),
             CC='gcc',HOSTCC='gcc',LD='ld',KBUILD_BUILD_USER='sofia',KBUILD_BUILD_HOST='offline',
             KBUILD_BUILD_TIMESTAMP='2026-12-14 08:00:58 UTC',KBUILD_BUILD_VERSION='1',
             KCONFIG_NOTIMESTAMP='1',SOURCE_DATE_EPOCH='1797235258',LOCALVERSION='')
    results=[]
    for label in ('A','B'):
        folder=work/label
        folder.mkdir()
        (folder/'.config').write_bytes(config)
        cmd=['/usr/bin/make','-C',str(source),'O='+str(folder),'ARCH=x86_64','CC=gcc','HOSTCC=gcc','LD=ld']
        log=work/(label+'.log')
        with log.open('xb') as f:
            for target in ('olddefconfig','bzImage'):
                print(label,target,log,flush=True)
                cp=subprocess.run(cmd+['-j2',target],env=env,stdout=f,stderr=subprocess.STDOUT,
                                  stdin=subprocess.DEVNULL)
                need(cp.returncode==0,log)
                final=(folder/'.config').read_bytes()
                need(not missing(final) and b'# CONFIG_MODULES is not set' in final,missing(final))
        img=folder/'arch/x86/boot/bzImage'
        data=img.read_bytes()
        need(data[510:512]==b'\x55\xaa' and data[514:518]==b'HdrS' and data[566]&1,'boot header')
        release=(folder/'include/config/kernel.release').read_text().strip()
        need(release=='7.3.8-gentoo-sofia-guest',release)
        results.append(dict(release=release,config=sha(folder/'.config'),kernel=sha(img),size=len(data)))
        print(label,results[-1])
    need(results[0]==results[1] and results[0]['kernel']!=IMAGE,'A/B mismatch or unchanged')
    return results[0]


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--build-kernel',action='store_true')
    args=parser.parse_args()
    need(os.getuid()==os.geteuid()!=0,'normal user')
    os.umask(0o077)
    root=Path.home()/'sofia-guest-r3'
    base=root/'kernel-r3'
    work=Path(tempfile.mkdtemp(prefix='r7-kernel.',dir=root))
    print('Arbeitsbereich',work,flush=True)
    for label in ('build-A','build-B'):
        folder=base/label
        config=(folder/'.config').read_bytes()
        need(hashlib.sha256(config).hexdigest()==CFG and sha(folder/'arch/x86/boot/bzImage')==IMAGE,label)
    issues=missing(config)
    print('r6 fehlende Kerneloptionen',issues)
    rows=inventory()
    for path,row in rows.items():
        print(path,row.get('review',row.get('sha256')),row.get('mode',''),row.get('needed',()))
    print('Quellbaum',base/'source','verfügbar',(base/'source/Makefile').is_file())
    info=dict(kernel_r6=IMAGE,missing=issues,host_candidates=rows,guest_ready=False,vm_started=False,
              live_enabled=False,source_provenance_verified=False)
    (work/'inventory.json').write_text(json.dumps(info,indent=2,sort_keys=True)+'\n')
    if args.build_kernel:
        info['candidate']=build(base,work,config)
        (work/'pair.json').write_text(json.dumps(info,indent=2,sort_keys=True)+'\n')
    print('Keine Installation, keine VM, keine Ausführungsfreigabe.')


if __name__=='__main__':
    main()
