"""Read-only r7 evidence replay. No subprocess, service or guest invocation."""
import ast
import json
import os
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE.parent)]
import d6 as q
from d6 import read,need,sha,canonical

HISTORY=HERE.parent/'history'
KERNEL='4516706723de6e49a571deecb8f70c574e1cb86c4ea55e1ccad1537c2c0d5160'
CONFIG='b8f566263d46c3a6b88a2bb32382e22792cd1643839d4a639ba10e3a16713b62'
RESULT='15ff4ad31ee61b634dd0aed5170fcb42aa272a4f93a81c8607045971956bcf3d'
BIND='210d2c40059bdc0a77b8605d8b8b2f26db6d5e0a78c19cbf579ec0c71ed3f9f4'
NONCE='cc64b0afa5b6790824a72d10c636ec0e'
CASES=['cpu','tasks','timeout','memory']
RUNS=[
('r7-d61.isd5rxlh','0c5a4fc9ff9db76c54781d13c0c9af09a0c7aac9d12d665ac51c1c5df11f3585',
'bfd776f4289decb6a18728ca53fe5e898da04035e4e104087018d00abd253609','r7-d61-wap6yh_x.attempt'),
('r7-d63r1.9tt44107',RESULT,BIND,'r7-d63r1-bxs44fc.attempt')]


def read_run(base,item):
    name,pin,binding,marker=item
    folder=base/name
    r=json.loads(read(folder/'result.json',pin))
    e=r['evidence']
    b=json.loads(read(folder/'binding.json',binding))
    claim=json.loads(read(folder/'claim.json',e['claim']))
    need(json.loads(read(base/marker))==dict(claim=e['claim'],report=str(folder)),'attempt')
    need(e['binding']==binding and b['claim']==e['claim'] and b['services']==e['services'],'binding')
    need(r['production_enabled'] is False and e['pidfd_exit'] and e['parent_empty'] and e['slice_removed']
         and e['observed']['returncode']==0 and e['observed']['diagnostic'] is True
         and 0<e['elapsed_seconds']<180,'termination')
    p=claim['plan']
    ref=q.expected_plan()
    need(all(p[k]==ref[k] for k in ('options','qemu','host_timeout_seconds','host_memory_bytes',
         'network','host_shares','init_sha256','serial_limit','base_plan_sha256'))
         and p['base_image']==q.IMAGE and p['production_enabled'] is False
         and p['files']['initramfs.cpio']==r['trial_sha256'] and p['limits']==list(q.w.BOUNDS),'profile')
    raw=read(folder/'serial.bin',e['observed']['serial'],262144)
    need(raw.endswith(b'\n') and not any(w in raw.lower() for w in
        (b'kernel panic',b'invalid opcode',b'segfault',b'traceback',b'kernel bug',b'oops:',b'power_off failed')),'serial')
    records=[x for x in raw.replace(b'\r\n',b'\n').split(b'\n')
             if any(k in x for k in (b'R7 ',b'D52 ',b'D54 ',b'D61 ',b'D62 '))]
    need(records[:6]==[v.encode() for v in ref['required_records'][:6]] and records[-1:]==[b'R7 D4 END 0'],'guest')
    return r,p,records[6:-1]


def validate_metrics(rows,nonce):
    need(len(rows)==6 and rows[0]==b'D62 START '+nonce.encode() and
         rows[-1]==b'D62 COMPLETE '+nonce.encode(),'sequence')
    result=[]
    for key,line in zip(CASES,rows[1:-1],strict=True):
        need(line.startswith(b'D62 METRIC ') and len(line)<512,'framing')
        m=json.loads(line[11:])
        need(canonical(m)==line[11:] and set(m)==set('case code empty marker ms oom pids readback removed status throttle usage'.split())
             and m['case']==key,'metric identity')
        need(all(m[k] is True for k in ('empty','marker','readback','removed')),'cleanup or marker')
        need(all(type(m[k]) is int and 0<=m[k]<10**12 for k in ('ms','oom','pids','usage','throttle')),'counters')
        need((m['oom']>0)==(key=='memory') and (m['pids']>0)==(key=='tasks'),'unexpected events')
        if key=='timeout':
            need(m['code'] is None and m['status']=='timeout' and 11900<=m['ms']<16000,'timeout')
        else:
            need(type(m['code']) is int and 0<m['ms']<12500,'exit')
            if key=='memory':
                need(m['code']==-9 and m['status']=='error','OOM')
            else:
                need(m['code']==0 and m['status']=='pass','success')
                if key=='cpu':
                    need(m['throttle']>0 and m['usage']>=1200000,'cpu')
        result.append(m)
    return result


def reconstruct(image,plan):
    # Extract literals only. Never import or execute a historical launcher.
    src=read(HISTORY/'sofia-r7-d63-r2.py','0204dc144ffc647915ffbee0298e132fde3d3a5784de6b25b3b10a1c88dd1502')
    values={n.targets[0].id:ast.literal_eval(n.value) for n in ast.parse(src).body
            if isinstance(n,ast.Assign) and isinstance(n.targets[0],ast.Name)
            and n.targets[0].id in ('GUEST','VALIDATOR','PROBE','MAKEFILE')}
    need(sha(values['PROBE'])==plan['probe'] and sha(values['MAKEFILE'])==plan['makefile'],'probe')
    files,_=q.d.parse(image,True)
    name='var/lib/sofia/worker-inputs/d62'
    entries={'Makefile':(0o444,values['MAKEFILE']),'probe.py':(0o444,values['PROBE'])}
    files[name]=(0o40755,b'')
    for key,(mode,b) in entries.items():
        files[name+'/'+key]=(0o100000|mode,b)
    config=f"\nNONCE={NONCE!r}\nEXPIRES={plan['expires']!r}\nINPUT_PIN={q.a.tree(entries)!r}\n"
    gate='opt/sofia/r7/gate.py'
    files[gate]=(0o100444,files[gate][1].split(b'def authorize():',1)[0]+
                 (config+values['VALIDATOR']+values['GUEST']).encode())
    sb='src/sofia/infrastructure/linux/sandbox.py'
    need(files['opt/sofia/'+sb][1]==read(HISTORY/'sandbox.r6'),'historical sandbox')
    files['opt/sofia/'+sb]=(0o100444,read(q.a.PROJECT/sb))
    return sha(q.g.pack(files))


def verify(base):
    q.d54.d52.evidence(base/'r7-d51.4tq063zz')
    q.d54.evidence(base/'r7-d53.25oxrzum')
    for folder,pin,tag in [
        ('r7-d62.tq2zclid','600232577523437608d2adc7a2c53d53689f00124952115b12e8bd212d876ac7',b'R7 D4 END 118'),
        ('r7-d62r1.7cvz6m4z','7b38427d97b542462cbe811abde32d1e970fae8c582a4151b4c41dcfed64e43e',b'D62 DIAG cpu probe-84'),
        ('r7-d62r2.qymfxz15','d2810e4acd7f30068bece7e5104acffe2cc86141edae097bfa22ca38b3a19949',b'interfaces=lo,sit0'),
        ('r7-d63._bxs44fc','54126cc5b2d0fd7aa83a3c4882a132a94f7520f18c887a39a7d053692cb4e66e',b'D62 DIAG cpu unclassified 41')]:
        report=json.loads(read(base/folder/'result.json',pin))
        ev=report['evidence']
        serial=read(base/folder/'serial.bin',ev['observed']['serial'],262144)
        need(report['tests_passed'] is False and ev['slice_removed'] and ev['parent_empty']
             and ev['pidfd_exit'] and tag in serial,'prior failure '+folder)
    q.verify_run(base/'r7-d55.n9z0hzab')
    r,p,rows=read_run(base,RUNS[0])
    job=r['job_sha256']
    need(r['trial_passed'] is True and p['job_sha256']==job and p['argv']==list(q.w.ARGV)
         and rows==[b'D61 START '+job.encode(),q.PREFIX+canonical(dict(code=0,fence=1,job=job,
           production_enabled=False,sha256=sha(q.w.EXPECTED),size=12,status='pass',version=1))],'Make result')
    print('D5.5 und D6.1 OK')
    r,p,rows=read_run(base,RUNS[1])
    need(r['tests_passed'] is True and p['nonce']==r['nonce']==NONCE and p['tests']==CASES
         and p['files']['bzImage']==r['kernel']==KERNEL and p['files']['kernel.config']==r['config']==CONFIG
         and p['kernel_parameters']=='console=ttyS0,115200 rdinit=/init sofia.d62='+NONCE+' -- sofia-r7-d4','trial')
    metrics=validate_metrics(rows,NONCE)
    for label in 'AB':
        work=base/'r7-nosit.ybmcqzgo'/label
        read(work/'arch/x86/boot/bzImage',KERNEL)
        cfg=read(work/'.config',CONFIG)
        q.d.check_config(cfg)
        need(b'# CONFIG_IPV6_SIT is not set' in cfg.splitlines(),'SIT')
        image=read(base/'r7-rootfix.mlq1ehlt'/(label+'.cpio'),q.IMAGE,q.g.MAX)
    need(reconstruct(image,p)==r['trial_sha256'],'reconstructed image')
    print('D6.3-r2 A/B und Test-Initramfs bestätigt',r['trial_sha256'])
    return dict(result=RESULT,metrics=metrics,trial_sha256=r['trial_sha256'],kernel=KERNEL,
                regression_log_sha256=p['regression_log_sha256'],production_enabled=False)


if __name__=='__main__':
    need(len(sys.argv)==1 and os.getuid()==os.geteuid()!=0,'nonroot')
    print(canonical(verify(Path.home()/'sofia-guest-r3')).decode())
