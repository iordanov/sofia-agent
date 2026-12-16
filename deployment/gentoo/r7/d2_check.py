"""Read-only check of the two specific tron builds. No guest or worker execution."""
from pathlib import Path
import hashlib, json, os, sys
REQ='CGROUPS CGROUP_SCHED FAIR_GROUP_SCHED CFS_BANDWIDTH MEMCG SWAP CGROUP_PIDS NAMESPACES USER_NS PID_NS IPC_NS NET_NS UTS_NS TMPFS PROC_FS SYSFS UNIX SECCOMP SERIAL_8250_CONSOLE BLK_DEV_INITRD BINFMT_ELF SMP'.split()
PIN=dict(release='7.3.8-gentoo-sofia-guest',
 config='df61aeb2a8bb7b4d5ef4f91accf553ad57b9c6ee7ea8081e99853f4f09582cb0',
 kernel='bbbb99e8b37df00ae5eb8c065af72b807cfce62873a72c778d56229cdff63e5d',size=15131648)
def need(ok,key):
    if not ok: raise ValueError(key)
def sha(raw): return hashlib.sha256(raw).hexdigest()
def audit(root):
    d=root/'r7-kernel.bd9kupex'
    src=root/'r7-d1.MIXcILRf/src'
    pair=json.loads((d/'pair.json').read_bytes())
    need(pair['candidate']==PIN,'pair.json')
    for key in ('guest_ready','live_enabled','vm_started'):
        need(pair[key] is False,key)
    first=None
    for label in 'AB':
        p=d/label
        cfg=(p/'.config').read_bytes()
        img=(p/'arch/x86/boot/bzImage').read_bytes()
        release=(p/'include/config/kernel.release').read_text().strip()
        lines=cfg.decode('ascii').splitlines()
        for key in REQ+['MODULES']:
            k='CONFIG_'+key
            entries=[x for x in lines if x.startswith(k+'=') or x=='# '+k+' is not set']
            need(entries==[('# '+k+' is not set') if key=='MODULES' else k+'=y'],label+' '+k)
        need(dict(release=release,config=sha(cfg),kernel=sha(img),size=len(img))==PIN,label+' Hash/Release/Größe')
        need(img[510:512]==b'\x55\xaa' and img[514:518]==b'HdrS' and img[566]&1,label+' Bootheader')
        if first is None: first=(cfg,img)
        need(first==(cfg,img),'A/B unterschiedlich')
        print(label,release,'MEMCG=y CFS_BANDWIDTH=y CGROUP_PIDS=y MODULES=n',len(REQ),'Pflichtoptionen OK')
    print('A/B bytegleich, SHA256 und pair.json OK')
    for path,pin in [('deployment/gentoo/r7/worker.py','645f9e72655d97d88b80bd135fe4ec3f01d42f616be466f4bce1255fe91b93c5'),
                     ('src/sofia/infrastructure/linux/sandbox.py','2e816454c8ea00daa55f28ad0322fde2aff0feade0f951eed60760bdf839d640')]:
        need(sha((src/path).read_bytes())==pin,path)
    print('Geprüfter D1-Code identisch. Sollwerte: cpu.max=100000 100000, memory.max=268435456, memory.swap.max=0, memory.oom.group=1, pids.max=16, /work=33554432 B, Ausgabe=4096 B, Timeout=12 s')
    print('D2 OFFLINE OK. Durchsetzung im Gast ungeprüft.')
if __name__=='__main__':
    try:
        need(os.getuid()==os.geteuid()!=0,'Als normaler Benutzer ausführen')
        audit(Path.home()/'sofia-guest-r3')
    except (OSError,ValueError,KeyError,TypeError,IndexError) as e:
        sys.exit('STOPP: '+str(e))
