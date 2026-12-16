"""Offline-only. Preserve D5.1 evidence and produce an instrumented locked copy."""
import os
import sys
import json
from pathlib import Path
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import d5_review as review
from d5_review import g,d,need,sha,read,canonical

RESULT='91e7be5d3be282b471c1bf8aff8836b424a0d84b3ff838fda6a22ae2b906f4f6'
GATE='opt/sofia/r7/gate.py'
EXTRA="""
def report_isolation(exc):
    names=('Trusted bootstrap interpreter required','Worker preflight failed',
           'Unsafe worker mount source','Trusted worker entry missing',
           'Snapshot digest mismatch','Untrusted snapshot root','Snapshot unreadable',
           'Snapshot entry limit','Untrusted snapshot entry','Snapshot byte limit',
           'Snapshot identity changed','Snapshot truncated','Snapshot grew',
           'Snapshot changed','Absolute configured paths required','Worker configuration required')
    code=names.index(str(exc))+1 if str(exc) in names else 0
    print('D52 CHECK',code,flush=True)
    from sofia.infrastructure.linux import preflight as pf
    import worker
    c=worker.CONFIG
    targets=(Path(sys.executable).resolve(),c.bubblewrap,c.rootfs,c.snapshot,
             c.rootfs/'opt/sofia/worker_entry.py',c.cgroup)
    for i,p in enumerate(targets):
        for j,q in enumerate((p,*p.parents)):
            try:
                s=q.lstat()
                if i==5 or s.st_uid or s.st_mode & 0o022 or q.is_symlink() or j==0:
                    print('D52 MODE',i,j,s.st_uid,s.st_gid,oct(s.st_mode),flush=True)
            except OSError as err:
                print('D52 STAT',i,j,err.errno,flush=True)
    for entry in pf.checks(c.agent_uid,c.worker_uid,c.worker_gid,c.bubblewrap,c.rootfs,c.snapshot,c.cgroup):
        print('D52 FLAG',entry.name,int(entry.ok),flush=True)
    print('D52 WRITE',int(os.access(c.cgroup,os.W_OK)),flush=True)

"""


def instrument(original):
    need(original==read(HERE/'gate.py'),'gate drift')
    text=original.decode()
    text=text.replace('class Once:',EXTRA+'class Once:')
    for i,anchor in enumerate(['    check_guest()','    worker.SandboxWorker(worker.CONFIG).preflight()',
                               "    pins=json.loads("],1):
        need(text.count(anchor)==1,'stage')
        text=text.replace(anchor,"    print('D52 STEP "+str(i)+"',flush=True)\n"+anchor)
    anchor="        print('R7 D4 DENIED'"
    need(text.count(anchor)==1,'denial')
    text=text.replace(anchor,"""        if type(exc).__name__=='IsolationError':
            try:
                report_isolation(exc)
            except Exception:
                print('D52 REPORT FAILED',flush=True)
"""+anchor)
    need(text[text.index('def authorize()'):text.index("if __name__")]==
         original.decode()[original.index(b'def authorize()'):original.index(b'if __name__')],'gate change')
    compile(text,'gate.py','exec')
    return text.encode()


def evidence(folder):
    result=json.loads(read(folder/'result.json',RESULT))
    ev=result['evidence']
    need(result['diagnostic_passed'] is False and result['worker_locked'] is True
         and result['production_enabled'] is False and ev['parent_empty'] and ev['slice_removed']
         and ev['pidfd_exit'] and ev['observed']['returncode']==0,'host result')
    data=read(folder/'serial.bin',ev['observed']['serial'],262144)
    need([line for line in data.decode('ascii','replace').splitlines() if 'R7 ' in line]==
         review.EXPECTED[:2]+['R7 D4 DENIED IsolationError','R7 D4 END 125'],'D5.1 serial')
    print('D5.1 Bericht und serielles Protokoll bestätigt. Gaststatus 125, Host bereinigt.')
    for word in (b'denied',b'permission',b'failed',b'cgroup',b'warning'):
        print('Kernelhinweis',word.decode(),sum(word in line.lower() and b'R7 ' not in line for line in data.splitlines()))


def prepare(raw):
    files,_=d.parse(raw,True)
    need(files[GATE][0]==0o100444 and not any(p.startswith('run/') for p in files),'gate profile')
    files[GATE]=(0o100444,instrument(files[GATE][1]))
    image=g.pack(files)
    need(d.parse(image,True)[0]==files and image!=raw,'readback')
    return image


def main():
    need(os.getuid()==os.geteuid()!=0 and len(sys.argv)==1,'nonroot')
    os.umask(0o077)
    root=Path.home()/'sofia-guest-r3'
    evidence(root/'r7-d51.4tq063zz')
    src=root/'r7-generic.hor7m_u0'
    review.review(src)
    out=Path(tempfile.mkdtemp(prefix='r7-trace.',dir=root))
    print('D52',out)
    sums=[]
    for label in 'AB':
        data=prepare(read(src/label/'initramfs.cpio',review.PINS['initramfs.cpio'],g.MAX))
        name=label+'.cpio'
        (out/name).write_bytes(data)
        need(read(out/name,cap=g.MAX)==data,'readback')
        if label=='B':
            need(read(out/'A.cpio',cap=g.MAX)==data,'A/B mismatch')
        print(name,len(data),sha(data))
        sums.append(sha(data)+'  '+name+'\n')
        del data
    (out/'SHA256SUMS').write_text(''.join(sums))
    print('D5.2 Offline: nur gate.py ergänzt. Keine VM, Worker gesperrt.')


if __name__=='__main__':
    main()
