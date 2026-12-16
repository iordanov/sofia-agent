"""Offline-only A/B kernel candidate for the existing loopback-only test."""
import hashlib,json,os,re,shutil,stat,subprocess,sys,tempfile
from pathlib import Path

BASE=Path.home()/'sofia-guest-r3'
CFG='df61aeb2a8bb7b4d5ef4f91accf553ad57b9c6ee7ea8081e99853f4f09582cb0'
OLD='bbbb99e8b37df00ae5eb8c065af72b807cfce62873a72c778d56229cdff63e5d'
RESULT='d2810e4acd7f30068bece7e5104acffe2cc86141edae097bfa22ca38b3a19949'
REQ='CGROUPS CGROUP_SCHED FAIR_GROUP_SCHED CFS_BANDWIDTH MEMCG SWAP CGROUP_PIDS NAMESPACES USER_NS PID_NS IPC_NS NET_NS UTS_NS TMPFS PROC_FS SYSFS UNIX SECCOMP SERIAL_8250_CONSOLE BLK_DEV_INITRD BINFMT_ELF SMP X86_64 DEVTMPFS MULTIUSER TTY NET IPV6'.split()


def need(cond,msg):
    if not cond:
        raise ValueError(msg)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def read(p,pin=None):
    need(p.resolve(strict=True)==p,str(p))
    with os.fdopen(os.open(p,os.O_NOFOLLOW|os.O_RDONLY|os.O_NONBLOCK),'rb') as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and 0<st.st_size<=32*1024**2,str(p))
        b=f.read(st.st_size+1)
        need(len(b)==st.st_size and (pin is None or sha(b)==pin),'SHA256 '+str(p))
        return b


def config(raw):
    rows={}
    for line in raw.decode('ascii').splitlines():
        m=re.fullmatch(r'CONFIG_(\w+)=(.*)|# CONFIG_(\w+) is not set',line)
        if m:
            key=m[1] or m[3]
            need(key not in rows,'duplicate '+key)
            rows[key]=m[2] if m[1] else 'n'
    return rows


def validate(old,new):
    a,b=config(old),config(new)
    need(a.get('IPV6_SIT')=='y' and b.get('IPV6_SIT')=='n','CONFIG_IPV6_SIT')
    need(b.get('MODULES')=='n','modules')
    need(all(b.get(k)=='y' for k in REQ),'missing '+str([k for k in REQ if b.get(k)!='y']))
    delta={k:[a.get(k,'n'),b.get(k,'n')] for k in sorted(a.keys()|b.keys()) if a.get(k,'n')!=b.get(k,'n')}
    need(all(x=='y' and y=='n' for x,y in delta.values()),'unexpected changes '+str(delta))
    return delta


def inputs():
    folder=BASE/'r7-d62r2.qymfxz15'
    r=json.loads(read(folder/'result.json',RESULT))
    ev=r['evidence']
    raw=read(folder/'serial.bin',ev['observed']['serial'])
    need(r['tests_passed'] is False and r['production_enabled'] is False and
         ev['parent_empty'] and ev['slice_removed'] and ev['pidfd_exit'] and ev['observed']['returncode']==0
         and b'D62 NET count=2 interfaces=lo,sit0 ipv4_routes=0 ipv6_entries=1' in raw
         and b'D62 DIAG cpu probe-84 ' in raw,'D6.2-r2')
    for label in 'AB':
        path=BASE/'r7-generic.hor7m_u0'/label
        old=read(path/'kernel.config',CFG)
        read(path/'bzImage',OLD)
    source=BASE/'kernel-r3/source'
    need(source.resolve(strict=True)==source and (source/'Makefile').is_file() and
         not (source/'.config').exists() and not (source/'include/config/auto.conf').exists(),'source')
    marker=b'CONFIG_IPV6_SIT=y\n'
    need(old.count(marker)==1,'SIT marker')
    candidate=old.replace(marker,b'# CONFIG_IPV6_SIT is not set\n')
    validate(old,candidate)
    return source,old,candidate


def build(source,old,candidate,out):
    for sub in ('home','tmp'):
        (out/sub).mkdir()
    env=dict(PATH='/usr/bin:/bin',LC_ALL='C',TZ='UTC',HOME=str(out/'home'),TMPDIR=str(out/'tmp'),
             CC='gcc',HOSTCC='gcc',LD='ld',KBUILD_BUILD_USER='sofia',KBUILD_BUILD_HOST='offline',
             KBUILD_BUILD_TIMESTAMP='2026-12-14 08:00:58 UTC',KBUILD_BUILD_VERSION='1',
             KCONFIG_NOTIMESTAMP='1',SOURCE_DATE_EPOCH='1797235258',LOCALVERSION='')
    sums=[]
    for label in 'AB':
        p=out/label
        p.mkdir()
        (p/'.config').write_bytes(candidate)
        log=out/(label+'.log')
        with log.open('xb') as f:
            for target in ('olddefconfig','bzImage'):
                print(label,target,log,flush=True)
                ret=subprocess.run(['/usr/bin/make','-C',str(source),'O='+str(p),'ARCH=x86_64','CC=gcc',
                    'HOSTCC=gcc','LD=ld','-j2',target],env=env,stdout=f,stderr=subprocess.STDOUT,
                    stdin=subprocess.DEVNULL)
                need(ret.returncode==0,str(log))
                cfg=read(p/'.config')
                delta=validate(old,cfg)
                print('Kconfig',delta,flush=True)
        img=read(p/'arch/x86/boot/bzImage')
        need(sha(img)!=OLD and len(img)>566 and img[510:512]==b'\x55\xaa' and img[514:518]==b'HdrS'
             and img[566]&1,'kernel')
        release=read(p/'include/config/kernel.release').decode().strip()
        need(release=='7.3.8-gentoo-sofia-guest',release)
        for name,data in [('.config',cfg),('arch/x86/boot/bzImage',img)]:
            if label=='B':
                need(read(out/'A'/name)==data,'A/B mismatch')
            sums.append(f'{sha(data)}  {label}/{name}\n')
            print(label,name,len(data),sha(data),flush=True)
    report=dict(previous=OLD,kernel=sha(img),config=sha(cfg),size=len(img),release=release,
                changes=delta,boot_authorized=False,vm_started=False,worker_enabled=False)
    data=json.dumps(report,sort_keys=True,indent=2).encode()+b'\n'
    (out/'candidate.json').write_bytes(data)
    sums.append(sha(data)+'  candidate.json\n')
    for entry in sums:
        pin,name=entry.strip().split('  ')
        read(out/name,pin)
    (out/'SHA256SUMS').write_text(''.join(sums))
    print('D6.2-r3 A/B bytegleich. Kandidat ohne SIT. Kein Gaststart.')


if __name__=='__main__':
    need(os.getuid()==os.geteuid()!=0 and sys.argv[1:] in (['--check'],['--build-kernel']),'nonroot --check / --build-kernel')
    os.umask(0o077)
    args=inputs()
    print('r2, Host-Bereinigung und alte Kernelpins OK. IPv6 und NET_NS bleiben aktiv.')
    if sys.argv[1]=='--build-kernel':
        need(shutil.disk_usage(BASE).free>12*1024**3,'mindestens 12 GiB frei erforderlich')
        out=Path(tempfile.mkdtemp(prefix='r7-nosit.',dir=BASE))
        print('D6.2-r3',out,flush=True)
        build(*args,out)
