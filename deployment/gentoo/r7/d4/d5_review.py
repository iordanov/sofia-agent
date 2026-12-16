"""Read-only diagnostic planning. No VM launcher, guest execution or host mounts."""
import json
import os
from pathlib import Path
import sys
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import generic as g
from generic import a,d,sha,read,need,canonical
from sofia.integration import vm_acceptance as vm

PINS={
'bwrap':'b5c4259be3662caea9721bc9c0364ca933db5556a885a04f72e283bd3e8ec8ed',
'make':'5d2253d266edf679c652c6bd376064721171be194999a1c5599d01c5496e905f',
'libcap.so.2':'9c07086bb37abcb755048f3f8fdcaf11451b82a49c7035b448587e5cdaddc023',
'initramfs.cpio':'0a4ffd5064296b72817472c8d7dbd6d149ac8a046e443e2f1bc7aa3985dc783e',
'd43.json':'acf85718828fae49191ff07601ef2ac84ba7423660d0066eb8460df643c51cc9',
'bzImage':g.OLD['bzImage'],'kernel.config':g.OLD['kernel.config']}
QEMU='2fc86693f11ce17dc0a63f9373c318ae81e80bcc0c9d10b88a26d76db5b4cb8c'
CPU='178bfbfd 80002001 00000000 2193fbfd 00000007'
EXPECTED=[f'R7 CPU {i} {CPU}' for i in range(2)]+['R7 D4 PREFLIGHT LOCKED','R7 D4 END 0']
LIMIT=262144


def transcript(raw):
    need(type(raw) is bytes and 0<len(raw)<=LIMIT and raw.endswith(b'\n'),'serial size or truncated')
    text=raw.replace(b'\r\n',b'\n').decode('ascii','replace')
    need(not any(s in text.lower() for s in ('kernel panic','invalid opcode','traceback','segfault',
             'power_off failed','sofia-r7-trial','sofia-r7 ','kernel bug','oops:')),'guest failure')
    records=[line for line in text.split('\n') if 'R7 ' in line]
    need(records==EXPECTED,'unexpected diagnostic sequence')
    return sha(raw)


def evaluate(raw,exitcode,elapsed_ms,empty,removed):
    need(type(exitcode) is int and exitcode==0 and type(elapsed_ms) is int and
         0<elapsed_ms<180000 and empty is True and removed is True,'host termination')
    return transcript(raw)


def profile():
    need(vm.LIVE_VM_ENABLED is False and sha(canonical(list(vm.QEMU_FIXED)))==
         '4330227961904c5155243b42a9d45cf48c64b6290575b3ec96020a07489f7ba9','QEMU profile drift')
    return dict(purpose='offline-review-only',options=list(vm.QEMU_FIXED),qemu=QEMU,
         kernel_parameters='console=ttyS0,115200 rdinit=/init -- sofia-r7-d4',
         files=PINS,guest_child_seconds=60,host_timeout_seconds=180,host_memory_bytes=2147483648,
         serial_limit=LIMIT,required_records=EXPECTED,worker_locked=True,boot_authorized=False,
         vm_started=False,network=False,host_shares=False,firmware_verified=False,
         requires_external_cleanup=True,live_acceptance=False)


def verify_guest(files,meta,tools):
    need(meta['profile']=='r7-d4.3' and meta['worker_locked'] is True and
         meta['boot_authorized'] is False and meta['vm_started'] is False and
         meta['initramfs_sha256']==PINS['initramfs.cpio'] and meta['kernel']==a.d2.PIN,'manifest')
    need(not any(p.startswith('run/') for p in files),'unexpected provisioning')
    need(files['dev/console']==(0o20600,b'') and files['init'][0]==0o100555 and
         sha(files['init'][1])==meta['init_sha256']=='4430eef4e04131dfb0f79fd0bcfc9e5476241a95fd50e8b43e88fb7d71f1e524','init')
    for name in ('gate.py','worker.py','identity.py','guest.py'):
        source=(HERE if name=='gate.py' else HERE.parent)/name
        need(files['opt/sofia/r7/'+name]==(0o100444,read(source)),'source '+name)
    need(files['etc/sofia/delegation.json']==(0o100444,canonical(a.delegation())),'delegation')
    for k,path in g.DEST.items():
        need(files[path]==(0o100555,tools[k]) and sha(tools[k])==meta['tools'][k],'tool '+k)
    pins=dict(rootfs=g.worker_digest(files),bwrap=sha(tools[g.BW]),executable=sha(tools[g.MK]))
    need(files['etc/sofia/d4.json']==(0o100444,canonical(pins)) and pins==meta['bindings'],'bindings')
    need(files[a.INPUT+'/Makefile']==(0o100444,a.w.MAKEFILE),'input')


def review(folder):
    for name,pin in PINS.items():
        x=read(folder/'A'/name,pin,g.MAX)
        need(x==read(folder/'B'/name,pin,g.MAX),'A/B '+name)
        print('A/B OK',name,len(x))
        del x
    files,_=d.parse(read(folder/'A/initramfs.cpio',PINS['initramfs.cpio'],g.MAX),True)
    meta=json.loads(read(folder/'A/d43.json',PINS['d43.json']))
    tools={k:read(folder/'A'/Path(k).name,PINS[Path(k).name]) for k in g.DEST}
    d.check_config(read(folder/'A/kernel.config',PINS['kernel.config']))
    verify_guest(files,meta,tools)
    print('PID 1, Gate, UID-Profil, Werkzeuge, Eingabe und Rootfs OK')
    plan=profile()
    fd=os.open('/usr/bin/qemu-system-x86_64',os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    try:
        vm.verify_qemu_fd(fd,QEMU)
    finally:
        os.close(fd)
    print('QEMU-Datei und r6-Profil geprüft. Keine Ausführung.')
    return plan


if __name__=='__main__':
    need(len(sys.argv)==1 and os.getuid()==os.geteuid()!=0,'normal user')
    os.umask(0o077)
    root=Path.home()/'sofia-guest-r3'
    plan=review(root/'r7-generic.hor7m_u0')
    out=Path(tempfile.mkdtemp(prefix='r7-plan.',dir=root))
    data=canonical(plan)+b'\n'
    (out/'plan.json').write_bytes(data)
    (out/'SHA256SUMS').write_text(sha(data)+'  plan.json\n')
    print('D5',out)
