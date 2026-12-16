"""Offline r7 D4.3 tests using synthetic sources, without a guest."""
import io
import lzma
from pathlib import Path
import struct
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zlib

old=sys.path[:]
try:
    sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'deployment/gentoo/r7/d4'))
    import generic as g
finally:
    sys.path[:]=old


def member(raw):
    b=b'LZIP\x01\x14'+lzma.compress(raw,format=lzma.FORMAT_RAW,
         filters=[dict(id=lzma.FILTER_LZMA1,dict_size=1<<20,lc=3,lp=0,pb=2)])
    return b+struct.pack('<IQQ',zlib.crc32(raw),len(raw),len(b)+20)


def tar(name):
    out=io.BytesIO()
    with tarfile.open(fileobj=out,mode='w') as stream:
        item=tarfile.TarInfo(name)
        item.size=4
        stream.addfile(item,io.BytesIO(b'test'))
    return member(out.getvalue())


class Generic(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.old={k:k.encode() for k in g.DEST}
        self.pins={k:g.sha(v) for k,v in self.old.items()}
        self.tools={k:v+b'-generic' for k,v in self.old.items()}
        self.files={dest:(0o100555,self.old[k]) for k,dest in g.DEST.items()}
        self.files['etc/sofia/d4.json']=(0o100444,g.canonical(dict(rootfs=g.worker_digest(self.files),
            executable=self.pins[g.MK],bwrap=self.pins[g.BW])))
        self.files['init']=(0o100555,b'locked')

    def test_multi_member(self):
        self.assertEqual(g.lzip(member(b'X')+member(b'YZ')),b'XYZ')

    def test_lzip_rejected(self):
        b=member(b'X')
        for bad in (b'',b[:-1],b+b'z',b[:-20]+bytes(20),b'bad',b[:5]+bytes([31])+b[6:]):
            with self.assertRaises((ValueError,lzma.LZMAError)):
                g.lzip(bad)

    def test_lzip_archive(self):
        name='make-4.4.1.tar.lz'
        data=tar('make-4.4.1/file')
        with patch.dict(g.SOURCES,{name:g.sha(data)}):
            folder=g.unpack(name,data,self.root)
            self.assertEqual((folder/'file').read_bytes(),b'test')

    def test_source_pins(self):
        for name in g.SOURCES:
            with self.assertRaisesRegex(ValueError,'source hash'):
                g.unpack(name,b'bad',self.root)

    def test_path_escape(self):
        name='make-4.4.1.tar.lz'
        data=tar('make-4.4.1/../file')
        with patch.dict(g.SOURCES,{name:g.sha(data)}), self.assertRaises(ValueError):
            g.unpack(name,data,self.root)

    def test_options(self):
        (self.root/'meson.options').write_text("option('man', type: 'feature')\noption('tests',type:'boolean')")
        self.assertEqual(g.meson_options(self.root),['-Dman=disabled','-Dtests=false'])

    def test_rebind(self):
        with patch.dict(g.a.TOOLS,self.pins):
            new,p=g.replace_tools(self.files,self.tools)
        self.assertEqual(new['init'],self.files['init'])
        self.assertNotEqual(p['rootfs'],g.worker_digest(self.files))
        self.assertEqual(p['rootfs'],g.worker_digest(new))
        self.assertEqual(p['executable'],g.sha(self.tools[g.MK]))
        self.assertEqual(p['bwrap'],g.sha(self.tools[g.BW]))
        self.assertEqual(new['etc/sofia/d4.json'][1],g.canonical(p))

    def test_tool_drift(self):
        with patch.dict(g.a.TOOLS,self.pins):
            for dest in g.DEST.values():
                with self.assertRaises(ValueError):
                    g.replace_tools({**self.files,dest:(0o100555,b'changed')},self.tools)

    def test_missing_tool(self):
        with self.assertRaisesRegex(ValueError,'tool set'):
            g.tool_check({},self.root)

    def test_console_roundtrip(self):
        files={'dev':(0o40755,b''),'dev/console':(0o20600,b''),'init':(0o100555,b'fixture')}
        raw=g.pack(files)
        self.assertEqual(g.d.parse(raw,True)[0],files)
        self.assertEqual(g.pack(files),raw)

    def test_cpu_rejection(self):
        from types import SimpleNamespace
        obj=SimpleNamespace(kind=3,soname='libcap.so.2',needed=('libcap.so.2',),
                            interpreter='/lib64/ld-linux-x86-64.so.2')
        with patch.object(g.a.r5,'inspect_elf',return_value=obj),patch.object(g.d,'inspect'), \
             patch.object(g.d,'instruction_hints',return_value=['shlx']),patch('builtins.print'), \
             self.assertRaisesRegex(ValueError,'CPU review'):
            g.tool_check(self.tools,self.root)


if __name__=='__main__':
    unittest.main()
