"""Rebuild only the guest /init. No VM, host mounts or privilege changes."""
import json
import os
from pathlib import Path
import sys
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import d52
from d52 import d,g,read,sha,need,review

RESULT='380b8324144e063d3acadb2b85d3a946d612fad54afc2eab110d9ac79bb07c07'
TRACE='3e7dda6bf1fe94ac672bbdef1471927b1d4867a506e0a08036bd040d41c924f9'
OLD='4430eef4e04131dfb0f79fd0bcfc9e5476241a95fd50e8b43e88fb7d71f1e524'


def evidence(path):
    r=json.loads(read(path/'result.json',RESULT))
    ev=r['evidence']
    need(r['worker_locked'] is True and r['trace_sha256']==TRACE and r['diagnostic_passed'] is False
         and ev['slice_removed'] and ev['parent_empty'] and ev['observed']['returncode']==0,'host')
    lines=read(path/'serial.bin',ev['observed']['serial'],262144).splitlines()
    for msg in (b'D52 CHECK 1',b'D52 MODE 0 3 0 0 0o41777',b'D52 FLAG cgroup_v2_delegated 1',
                b'R7 D4 DENIED IsolationError',b'R7 D4 END 125'):
        need(lines.count(msg)==1,'D5.3 serial')
    print('D5.3: Gastwurzel 01777 und Host-Bereinigung bestätigt.')


def replace(raw,init):
    files,_=d.parse(raw,True)
    need(files['init'][0]==0o100555 and sha(files['init'][1])==OLD and sha(init)!=OLD,'init')
    need(files[d52.GATE]==(0o100444,d52.instrument(read(HERE/'gate.py'))),'locked gate')
    need(not any(p.startswith('run/') for p in files),'provisioning')
    files['init']=(0o100555,init)
    data=g.pack(files)
    need(d.parse(data,True)[0]==files,'readback')
    return data


def main():
    need(os.getuid()==os.geteuid()!=0 and len(sys.argv)==1,'nonroot')
    os.umask(0o077)
    root=Path.home()/'sofia-guest-r3'
    evidence(root/'r7-d53.25oxrzum')
    out=Path(tempfile.mkdtemp(prefix='r7-rootfix.',dir=root))
    sums=[]
    for label in 'AB':
        with tempfile.TemporaryDirectory(dir=out) as td:
            tmp=Path(td)
            init=d.compile_init(tmp)
            d.inspect(init,tmp)
            need(not d.instruction_hints(init,tmp),'CPU flags')
            data=replace(read(root/'r7-trace.zio3tqwi'/(label+'.cpio'),TRACE,g.MAX),init)
            files,_=d.parse(data,True)
            d.abi(files,init,tmp)
            del files
        for ext,raw in (('.init',init),('.cpio',data)):
            name=label+ext
            (out/name).write_bytes(raw)
            need(read(out/name,cap=g.MAX)==raw,'verify')
            if label=='B':
                need(read(out/('A'+ext),cap=g.MAX)==raw,'A/B mismatch')
            print(name,len(raw),sha(raw))
            sums.append(sha(raw)+'  '+name+'\n')
        del data,raw
    (out/'SHA256SUMS').write_text(''.join(sums))
    print('D54',out)


if __name__=='__main__':
    main()
