"""Offline r7 D6. Bind the locked diagnostic to a fixed synthetic Make trial."""
import json
import os
from pathlib import Path
import sys
import tempfile

HERE=Path(__file__).resolve().parent
# A previous test may have imported assets and restored its temporary path.
sys.path[:0]=[str(HERE),str(HERE.parent)]
import d54
from d54 import g,d,read,sha,need,review
from generic import a,canonical
from fixture import fixture
import worker as w

RESULT='0fb212f38b4a326bb1a499119fe107fa1b0326b79547c90916927e3658f0a49f'
BINDING='27b9eb370ba2670664a35a434f59bfe9ae9563ee27b5e7da8f45fc0800b05c5b'
IMAGE='e2cb16cc2a0e407ea0ee61b42ebbac77843d759999dae79fc69352146eac8b27'
INIT='c1b542c79a375328dad3ff4ece8fd76688d837ef584f2fed2fa67df3f3d87aab'
STEPS=['D54 ROOT 0755 OK','D52 STEP 1','D52 STEP 2','D52 STEP 3']
NOW=100  # Fixed offline clock, intentionally expired for any real submission.
PREFIX=b'SOFIA-R7 '


def expected_plan():
    p=json.loads(canonical(review.profile()))
    p.update(base_plan_sha256=sha(canonical(p)+b'\n'),init_sha256=INIT,
             purpose='one-locked-diagnostic-d55')
    p['files']['initramfs.cpio']=IMAGE
    p['required_records'][2:2]=STEPS
    return p


def check_trace(raw):
    review.transcript(raw)
    lines=raw.decode('ascii','replace').splitlines()
    need([s for s in lines if any(t in s for t in ('R7 ','D52 ','D54 '))]
         ==expected_plan()['required_records'],'D5.5 sequence')


def verify_run(folder):
    r=json.loads(read(folder/'result.json',RESULT))
    ev=r['evidence']
    binding=json.loads(read(folder/'binding.json',BINDING))
    claim=json.loads(read(folder/'claim.json',ev['claim']))
    plan=expected_plan()
    need(claim['plan']==plan and r['base_plan_sha256']==plan['base_plan_sha256'] and
         r['trace_sha256']==IMAGE and ev['binding']==BINDING and binding['claim']==ev['claim']
         and binding['services']==ev['services'],'D5.5 binding')
    need(r['diagnostic_passed'] is True and r['worker_locked'] is True and
         r['production_enabled'] is False and ev['pidfd_exit'] is True and
         ev['observed']['diagnostic'] is True,'D5.5 status')
    raw=read(folder/'serial.bin',ev['observed']['serial'],review.LIMIT)
    review.evaluate(raw,ev['observed']['returncode'],int(ev['elapsed_seconds']*1000),
                    ev['parent_empty'],ev['slice_removed'])
    check_trace(raw)
    return sha(raw)


def image_pins(raw):
    files,_=d.parse(raw,True)
    need(files['init'][0]==0o100555 and sha(files['init'][1])==INIT,'PID 1')
    need(files['opt/sofia/r7/gate.py']==(0o100444,d54.d52.instrument(read(HERE/'gate.py')))
         and not any(p.startswith('run/') for p in files),'gate')
    for name in ('worker.py','guest.py','identity.py'):
        need(files['opt/sofia/r7/'+name]==(0o100444,read(HERE.parent/name)),name)
    need(files['etc/sofia/delegation.json']==(0o100444,canonical(a.delegation())),'limits')
    for k,path in g.DEST.items():
        mode,data=files[path]
        need(mode==0o100555 and sha(data)==review.PINS[Path(k).name],k)
    pins=dict(rootfs=g.worker_digest(files),bwrap=review.PINS['bwrap'],executable=review.PINS['make'])
    need(files['etc/sofia/d4.json']==(0o100444,canonical(pins)),'worker pins')
    need([p for p in files if p.startswith(a.INPUT+'/')]==[a.INPUT+'/Makefile']
         and files[a.INPUT+'/Makefile']==(0o100444,w.MAKEFILE),'Makefile')
    for name in ('sandbox.py','preflight.py'):
        path='src/sofia/infrastructure/linux/'+name
        need(files["opt/sofia/"+path]==(0o100444,read(HERE.parent/"history/sandbox.r6" if name=="sandbox.py" else a.PROJECT/path)),name)
    return pins


def job_for(pins):
    root,exe=w.Digest(pins['rootfs']),w.Digest(pins['executable'])
    need(pins['executable']==review.PINS['make'] and pins['bwrap']==review.PINS['bwrap'],'tool')
    job=fixture(NOW,root,exe)
    return w.validate_request(job.raw,job.digest,root,exe,NOW)


class Receipt:
    """An invalid first packet consumes this offline verifier as well."""
    def __init__(self,job):
        self.job=job
        self.spent=False

    def accept(self,packet):
        need(not self.spent,'spent')
        self.spent=True
        need(type(packet) is bytes and 0<len(packet)<=4096 and packet.startswith(PREFIX)
             and packet.endswith(b'\n') and packet.count(b'\n')==1,'framing')
        obs=w.validate_result(packet[len(PREFIX):-1],self.job)
        need(obs.status=='pass','trial unsuccessful')
        return obs


def simulate(pins):
    job=job_for(pins)
    obs=w.Observation('pass',0,sha(w.EXPECTED),len(w.EXPECTED))
    packet=PREFIX+w.result(job,obs)+b'\n'
    need(Receipt(job).accept(packet)==obs,'result')
    limits=w.Limits(*w.BOUNDS)
    argv=a.sandbox.command(w.CONFIG,w.ARGV,limits)
    need(tuple(argv[-len(w.ARGV):])==w.ARGV and '--unshare-net' in argv and
         a.sandbox._controls(limits)==a.LIMITS,'sandbox plan')
    return dict(mode='simulation-only',approval_issued=False,worker_started=False,
        production_enabled=False,vm_started=False,boot_authorized=False,diagnostic_result=RESULT,
        image=IMAGE,toolchain=pins,argv=list(w.ARGV),makefile_sha256=sha(w.MAKEFILE),
        expected_output_sha256=sha(w.EXPECTED),expected_bytes=len(w.EXPECTED),
        controls=a.delegation(),offline_job_digest=job.digest.value,expired_at=job.data['expires'],
        simulated_packet_sha256=sha(packet))


def main():
    need(os.getuid()==os.geteuid()!=0 and len(sys.argv)==1,'normal user')
    os.umask(0o077)
    root=Path.home()/'sofia-guest-r3'
    serial=verify_run(root/'r7-d55.n9z0hzab')
    print('D5.5 Ergebnis, Host-Bereinigung und gesperrter Gast bestätigt.')
    src=root/'r7-rootfix.mlq1ehlt'
    data=read(src/'A.cpio',IMAGE,g.MAX)
    need(data==read(src/'B.cpio',IMAGE,g.MAX),'A/B')
    pins=image_pins(data)
    print('A/B, PID 1, Sperre, Werkzeuge, Rootfs und Makefile OK.')
    report=simulate(pins)
    report['prior_serial']=serial
    out=Path(tempfile.mkdtemp(prefix='r7-trial-plan.',dir=root))
    sums=[]
    for name,b in [('trial-plan.json',canonical(report)+b'\n'),('Makefile.preview',w.MAKEFILE)]:
        with (out/name).open('xb') as f:
            f.write(b)
        need(read(out/name)==b,'readback')
        sums.append(sha(b)+'  '+name+'\n')
    (out/'SHA256SUMS').write_text(''.join(sums))
    print('Simulation OK. Ergebnis erwartet: SOFIA-R7-OK, 12 Bytes.')
    print('D6_OUT',out)


if __name__=='__main__':
    main()
