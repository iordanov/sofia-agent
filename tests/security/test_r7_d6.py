"""Offline-only. No real worker or Make invocation."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

paths=sys.path[:]
try:
    sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'deployment/gentoo/r7/d4'))
    import d6 as q
finally:
    sys.path[:]=paths


class OfflineTrial(unittest.TestCase):
    def setUp(self):
        self.pins=dict(rootfs='0'*64,bwrap=q.review.PINS['bwrap'],executable=q.review.PINS['make'])
        self.job=q.job_for(self.pins)
        self.obs=q.w.Observation('pass',0,q.sha(q.w.EXPECTED),12)
        self.packet=q.PREFIX+q.w.result(self.job,self.obs)+b'\n'

    def test_locked(self):
        with patch.object(q.w.SandboxWorker,'run',side_effect=AssertionError):
            plan=q.simulate(self.pins)
        self.assertFalse(any(plan[k] for k in ('approval_issued','boot_authorized','worker_started',
                                               'production_enabled','vm_started')))
        self.assertEqual(plan['expected_bytes'],12)
        self.assertEqual(plan['expired_at'],400)

    def test_prior_trace(self):
        raw=('\r\n'.join(q.expected_plan()['required_records'])+'\r\n').encode()
        q.check_trace(raw)
        for bad in (raw+raw,raw.replace(b'0755',b'1777'),raw.replace(b'LOCKED',b'PASS'),
                    raw+b'D52 CHECK 1\n',raw.replace(b'STEP 2',b'STEP 3')):
            with self.assertRaises(ValueError):
                q.check_trace(bad)

    def test_replay(self):
        r=q.Receipt(self.job)
        self.assertEqual(r.accept(self.packet),self.obs)
        with self.assertRaises(ValueError):
            r.accept(self.packet)

    def test_bad_first(self):
        r=q.Receipt(self.job)
        with self.assertRaises(ValueError):
            r.accept(b'bad')
        with self.assertRaises(ValueError):
            r.accept(self.packet)

    def test_framing(self):
        for bad in (self.packet[:-1],self.packet*2,b'x'+self.packet,b'A'*4097,self.packet+b'\n'):
            with self.assertRaises(ValueError):
                q.Receipt(self.job).accept(bad)

    def test_failed_outcomes(self):
        for status,code,n in [('error',2,0),('timeout',None,0),('output_limit',None,4096)]:
            obs=q.w.Observation(status,code,'0'*64,n)
            packet=q.PREFIX+q.w.result(self.job,obs)+b'\n'
            with self.assertRaises(ValueError):
                q.Receipt(self.job).accept(packet)

    def test_binding(self):
        other=q.job_for(dict(self.pins,rootfs='1'*64))
        with self.assertRaises(ValueError):
            q.Receipt(other).accept(self.packet)

    def test_tool_swap(self):
        for k in ('executable','bwrap'):
            with self.assertRaises(ValueError):
                q.job_for({**self.pins,k:'0'*64})

    def test_expired(self):
        with self.assertRaises(ValueError):
            q.w.validate_request(self.job.raw,self.job.digest,q.w.Digest(self.pins['rootfs']),
                                 q.w.Digest(self.pins['executable']),400)

    def test_result_tamper(self):
        for old,new in [(b'false',b'true'),(b'"size":12',b'"size":13'),
                        (b'"fence":1',b'"fence":2'),(self.obs.output_sha256.encode(),b'0'*64)]:
            with self.assertRaises(ValueError):
                q.Receipt(self.job).accept(self.packet.replace(old,new))


if __name__=='__main__':
    unittest.main()
