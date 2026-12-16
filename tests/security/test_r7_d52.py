from pathlib import Path
import unittest
import sys
from unittest.mock import patch
paths=sys.path[:]
try:
    sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'deployment/gentoo/r7/d4'))
    import d52 as q
finally:
    sys.path[:]=paths


class Trace(unittest.TestCase):
    def test_locked(self):
        scope={'__name__':'fixture'}
        exec(q.instrument(q.read(q.HERE/'gate.py')),scope)
        self.assertIs(scope['authorize'](),False)

    def test_drift(self):
        with self.assertRaises(ValueError):
            q.instrument(b'changed')

    def test_archive(self):
        files={'opt':(0o40755,b''),'opt/sofia':(0o40755,b''),'opt/sofia/r7':(0o40755,b''),
               q.GATE:(0o100444,q.read(q.HERE/'gate.py')),'init':(0o100555,b'fixture')}
        raw=q.g.pack(files)
        result=q.prepare(raw)
        self.assertEqual(result,q.prepare(raw))
        new,_=q.d.parse(result,True)
        self.assertEqual([p for p in new if new[p]!=files[p]],[q.GATE])

    def test_no_exception_data(self):
        scope={'__name__':'fixture'}
        exec(q.instrument(q.read(q.HERE/'gate.py')),scope)
        with patch('builtins.print') as output:
            try:
                scope['report_isolation'](ValueError('secret'))
            except ImportError:
                pass
            self.assertNotIn('secret',str(output.call_args_list))
            self.assertEqual(output.call_args_list[0].args,('D52 CHECK',0))


if __name__=='__main__':
    unittest.main()
