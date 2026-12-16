"""Standard library tests. Neither init nor the real launcher is executed."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

old=sys.path[:]
try:
    sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'deployment/gentoo/r7/d4'))
    import d4_build as d
    import gate
finally:
    sys.path[:]=old


class D4(unittest.TestCase):
    def test_locked(self):
        mock=Mock()
        with patch.dict('os.environ',{'SOFIA_ALLOW':'1'}):
            self.assertEqual(gate.Once().start(lambda:None,gate.authorize,mock),'LOCKED')
        mock.assert_not_called()

    def test_once(self):
        once=gate.Once()
        # A simulated positive decision can call only the mock.
        mock=Mock(side_effect=OSError)
        with self.assertRaises(OSError):
            once.start(lambda:None,lambda:True,mock)
        with self.assertRaises(ValueError):
            once.start(lambda:None,lambda:True,mock)
        mock.assert_called_once_with()

    def test_denial_spent(self):
        once=gate.Once()
        mock=Mock()
        with self.assertRaises(RuntimeError):
            once.start(Mock(side_effect=RuntimeError),mock,mock)
        with self.assertRaises(ValueError):
            once.start(mock,mock,mock)
        mock.assert_not_called()

    def test_strict_grant(self):
        for v in (1,'yes',None):
            mock=Mock()
            self.assertEqual(gate.Once().start(lambda:None,lambda:v,mock),'LOCKED')
            mock.assert_not_called()

    def test_host_denied(self):
        with patch.object(sys,'argv',['test']), self.assertRaises(ValueError):
            gate.preflight()

    def test_config(self):
        keys=d.a.d2.REQ+['DEVTMPFS','MULTIUSER','TTY','X86_64']
        raw=(''.join('CONFIG_'+k+'=y\n' for k in keys)+'# CONFIG_MODULES is not set\n').encode()
        d.check_config(raw)
        for key in keys:
            with self.assertRaises(ValueError):
                d.check_config(raw.replace(('CONFIG_'+key+'=y').encode(),b''))

    def test_symbol_versions(self):
        raw="""Version definition section '.gnu.version_d'
  0x0010: Rev: 1  Flags: none  Index: 2  Cnt: 1  Name: ABI_1
Version needs section '.gnu.version_r'
  0000: Version: 1  File: libc.so.6  Cnt: 1
  0010: Name: GLIBC_2.34  Flags: none  Version: 2
    Name: audit"""
        self.assertEqual(d.version_info(raw),([('libc.so.6','GLIBC_2.34')],{'ABI_1'}))

    def test_isa(self):
        with tempfile.TemporaryDirectory() as t,patch.object(d.subprocess,'run') as r:
            r.return_value.stdout=b'x86 ISA needed: x86-64-v3'
            with self.assertRaises(ValueError):
                d.inspect(b'fixture',Path(t))

    def test_used_is_distinct(self):
        with tempfile.TemporaryDirectory() as t,patch.object(d.subprocess,'run') as r:
            r.return_value.stdout=b'x86 ISA used: x86-64-v3\nx86 ISA needed: x86-64-baseline'
            self.assertEqual(d.inspect(b'fixture',Path(t)),([],set()))

    def test_all_levels(self):
        with tempfile.TemporaryDirectory() as t,patch.object(d.subprocess,'run') as r:
            for level in ('v2','v3','v4'):
                r.return_value.stdout=('x86 ISA needed: x86-64-'+level).encode()
                with self.assertRaisesRegex(ValueError,level):
                    d.inspect(b'fixture',Path(t))

    def test_all_rejections(self):
        import io
        from contextlib import redirect_stdout
        guest='usr/bin/python3'
        files={p:(0o100555,b'\x7fELF') for p in (guest,d.a.ROOT+'/'+guest)}
        output=io.StringIO()
        with patch.object(d.a,'review_files',return_value={'edges':[]}), \
             patch.object(d,'details',return_value=(([('libc.so.6','VERSION')],set()),['x86 ISA needed: x86-64-v3'])), \
             patch.object(d,'sources'), redirect_stdout(output), self.assertRaisesRegex(ValueError,'incompatible'):
            d.abi(files,b'init',None)
        for label in ('guest /init','guest /usr/bin/python3','worker /usr/bin/python3'):
            self.assertIn('ISA-STOPP '+label,output.getvalue())
        self.assertIn('ABI-STOPP worker',output.getvalue())

    def test_tron_six_paths(self):
        for role,tool in [('guest','bwrap'),('worker','make')]:
            for name,features,used in [(tool,'x86, XMM, YMM','x86-64-v3'),
                    ('libc.so.6','x86, x87, XMM, YMM, ZMM, MASK','x86-64-v2, x86-64-v3, x86-64-v4'),
                    ('libm.so.6','x86, x87, XMM, YMM','x86-64-v2, x86-64-v3')]:
                with self.subTest(role=role,name=name):
                    line=('Properties: x86 feature: IBT, SHSTK, x86 ISA needed: x86-64-baseline, '
                          'x86 feature used: '+features+', x86 ISA used: x86-64-baseline, '+used)
                    self.assertEqual(d.isa_errors(line),[])

    def test_mixed_same_line(self):
        for level in ('v2','v3','v4'):
            field='x86-64-baseline, x86-64-'+level
            line='x86 ISA needed: '+field+', x86 ISA used: x86-64-baseline'
            self.assertEqual(d.isa_errors(line),['ISA needed: '+field])

    def test_needed_after_used(self):
        self.assertEqual(d.isa_errors('x86 ISA used: x86-64-v4, x86 ISA needed: x86-64-baseline'),[])
        self.assertTrue(d.isa_errors('x86 ISA used: x86-64-baseline, x86 ISA needed: x86-64-v2'))

    def test_unknown_level(self):
        self.assertTrue(d.isa_errors('x86 ISA needed: x86-64-v5'))
        self.assertTrue(d.isa_errors('x86 ISA needed: '))

    def test_archive(self):
        raw=d.a.archive({'etc/sofia/test':(0o444,b'x'),'opt/sofia/r7/test':(0o444,b'y')},{'dev'})
        files,pos=d.parse(raw)
        meta={'rootfs':'0'*64,'executable':'1'*64}
        x=d.extend(raw,files,pos,b'example',meta)
        self.assertEqual(x,d.extend(raw,files,pos,b'example',meta))
        parsed,_=d.parse(x,True)
        self.assertEqual(parsed['init'],(0o100555,b'example'))
        self.assertEqual(parsed['dev/console'],(0o20600,b''))
        for p in ('init','run/approval.json','dev/console'):
            with self.assertRaises(ValueError):
                d.extend(raw,{**files,p:None},pos,b'example',meta)

    def test_corruption(self):
        raw=d.a.archive({'file':(0o444,b'test')},set())
        for data in (raw[:-1],raw+b'\0'*512,raw.replace(b'file',b'../x'),raw[:22]+b'00000001'+raw[30:],
                     raw.replace(b'070701',b'070702'),raw[:-1]+b'x'):
            with self.assertRaises(ValueError):
                d.parse(data)

    def test_pins(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'runtime.cpio'
            p.write_bytes(b'wrong')
            with self.assertRaises(ValueError):
                d.build(p.parent)

    def test_compiler_pair(self):
        with tempfile.TemporaryDirectory() as t, tempfile.TemporaryDirectory() as u:
            x=d.compile_init(Path(t))
            y=d.compile_init(Path(u))
            self.assertEqual(x,y)
            needs,_=d.inspect(x,Path(t))
            self.assertIn('libc.so.6',{lib for lib,_ in needs})
            self.assertTrue(all(n.startswith('GLIBC_') for _,n in needs))


if __name__=='__main__':
    unittest.main()
