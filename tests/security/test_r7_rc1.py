"""Recorded metrics from tron and rejection cases. No guest launch."""
import sys
import unittest
from pathlib import Path
paths=sys.path[:]
try:
    sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'deployment/gentoo/r7/d4'))
    import rc1 as r
finally:
    sys.path[:]=paths


class Replay(unittest.TestCase):
    def setUp(self):
        self.metrics=[]
        for case,code,ms,oom,pids,state,throttle,usage in [
                ('cpu',0,5331,0,0,'pass',18,4261573),
                ('tasks',0,3223,0,1,'pass',1,2511079),
                ('timeout',None,12001,0,0,'timeout',2,2203123),
                ('memory',-9,3548,5,0,'error',1,2774475)]:
            self.metrics.append(dict(case=case,code=code,empty=True,marker=True,ms=ms,oom=oom,
                                     pids=pids,readback=True,removed=True,status=state,throttle=throttle,usage=usage))

    def rows(self):
        return [b'D62 START '+r.NONCE.encode()]+[b'D62 METRIC '+r.canonical(m) for m in self.metrics]+[
            b'D62 COMPLETE '+r.NONCE.encode()]

    def test_metrics(self):
        self.assertEqual(self.metrics,r.validate_metrics(self.rows(),r.NONCE))

    def test_order(self):
        rows=self.rows()
        for bad in (rows[:-1],rows+rows,rows[:1]+rows[1:5][::-1]+rows[-1:]):
            with self.assertRaises(ValueError):
                r.validate_metrics(bad,r.NONCE)

    def test_nonce(self):
        with self.assertRaises(ValueError):
            r.validate_metrics(self.rows(),'0'*32)

    def test_controls(self):
        for k in ('empty','marker','removed','readback'):
            self.metrics[0][k]=False
            with self.assertRaises(ValueError):
                r.validate_metrics(self.rows(),r.NONCE)
            self.metrics[0][k]=True

    def test_limits(self):
        for i,k,v in [(0,'usage',0),(0,'throttle',0),(1,'pids',0),(2,'ms',100),
                      (3,'oom',0),(3,'code',0),(0,'code',False),(2,'ms',True)]:
            old=self.metrics[i][k]
            self.metrics[i][k]=v
            with self.assertRaises(ValueError):
                r.validate_metrics(self.rows(),r.NONCE)
            self.metrics[i][k]=old

    def test_image(self):
        files={p:(0o40755,b'') for p in ('var','var/lib','var/lib/sofia','var/lib/sofia/worker-inputs',
                 'opt','opt/sofia','opt/sofia/r7','opt/sofia/src','opt/sofia/src/sofia',
                 'opt/sofia/src/sofia/infrastructure','opt/sofia/src/sofia/infrastructure/linux')}
        files['opt/sofia/r7/gate.py']=(0o100444,r.q.d54.d52.instrument(r.read(r.HERE/'gate.py')))
        files['opt/sofia/src/sofia/infrastructure/linux/sandbox.py']=(0o100444,r.read(r.HISTORY/'sandbox.r6'))
        import ast
        data=ast.parse(r.read(r.HISTORY/'sofia-r7-d63-r2.py'))
        vals={n.targets[0].id:ast.literal_eval(n.value) for n in data.body if isinstance(n,ast.Assign)
              and getattr(n.targets[0],'id',None) in ('PROBE','MAKEFILE')}
        plan=dict(expires=100,probe=r.sha(vals['PROBE']),makefile=r.sha(vals['MAKEFILE']))
        raw=r.q.g.pack(files)
        self.assertEqual(r.reconstruct(raw,plan),r.reconstruct(raw,plan))
        with self.assertRaises(ValueError):
            r.reconstruct(raw,dict(plan,probe='0'*64))
