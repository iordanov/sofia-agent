"""Synthetic event validation, no live execution."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

saved=sys.path[:]
try:
    sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'deployment/gentoo/r7/d4'))
    import d5_review as r
finally:
    sys.path[:]=saved

RAW=('Linux\r\n'+'\r\n'.join(r.EXPECTED)+'\r\n').encode()


class Review(unittest.TestCase):
    def test_locked(self):
        plan=r.profile()
        self.assertTrue(plan['worker_locked'])
        self.assertFalse(any(plan[k] for k in ('boot_authorized','vm_started','network','host_shares')))
        self.assertTrue(plan['kernel_parameters'].endswith('-- sofia-r7-d4'))

    def test_live_refused(self):
        with patch.object(r.vm,'LIVE_VM_ENABLED',True),self.assertRaises(ValueError):
            r.profile()

    def test_profile_drift(self):
        with patch.object(r.vm,'QEMU_FIXED',()),self.assertRaises(ValueError):
            r.profile()

    def test_success(self):
        self.assertEqual(r.evaluate(RAW,0,5000,True,True),r.sha(RAW))

    def test_host_failures(self):
        for args in [(1,1,True,True),(False,1,True,True),(0,180000,True,True),
                     (0,1,False,True),(0,1,True,False)]:
            with self.assertRaises(ValueError):
                r.evaluate(RAW,*args)

    def test_serial(self):
        for b in (RAW[:-1],RAW+RAW,RAW.replace(b'LOCKED',b'PASS'),RAW.replace(b'END 0',b'END 1'),
                  RAW.replace(b'CPU 0',b'CPU 1'),b'x'*r.LIMIT+RAW):
            with self.assertRaises(ValueError):
                r.transcript(b)

    def test_late_errors(self):
        for b in (b'Kernel panic',b'R7 D4 POWER_OFF FAILED 1',b'SOFIA-R7 {}',b'invalid opcode'):
            with self.assertRaises(ValueError):
                r.transcript(RAW+b+b'\n')

    def test_pins(self):
        self.assertEqual(len(r.PINS),7)
        for v in [*r.PINS.values(),r.QEMU]:
            self.assertRegex(v,r'^[0-9a-f]{64}$')


if __name__=='__main__':
    unittest.main()
