import sys
import unittest
from pathlib import Path
from unittest.mock import patch
paths=sys.path[:]
try:
    sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'deployment/gentoo/r7/d4'))
    import d54 as q
finally:
    sys.path[:]=paths


class RootFix(unittest.TestCase):
    def setUp(self):
        self.items={'init':(0o100555,b'old'),'opt':(0o40755,b''),'opt/sofia':(0o40755,b''),
                    'opt/sofia/r7':(0o40755,b''),q.d52.GATE:(0o100444,q.d52.instrument(q.read(q.HERE/'gate.py')))}
        p=patch.object(q,'OLD',q.sha(b'old'))
        p.start()
        self.addCleanup(p.stop)

    def test_only_init(self):
        raw=q.g.pack(self.items)
        changed=q.replace(raw,b'new')
        self.assertEqual(changed,q.replace(raw,b'new'))
        self.assertEqual(q.d.parse(changed,True)[0],dict(self.items,init=(0o100555,b'new')))

    def test_lock(self):
        self.items[q.d52.GATE]=(0o100444,b'bad')
        with self.assertRaises(ValueError):
            q.replace(q.g.pack(self.items),b'new')

    def test_unchanged(self):
        with self.assertRaises(ValueError):
            q.replace(q.g.pack(self.items),b'old')

    def test_provisioning(self):
        self.items.update({'run':(0o40755,b''),'run/job':(0o100444,b'job')})
        with self.assertRaises(ValueError):
            q.replace(q.g.pack(self.items),b'new')


if __name__=='__main__':
    unittest.main()
