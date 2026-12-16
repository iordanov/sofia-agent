"""No execution of ELF fixtures, mounting or guest startup."""
from dataclasses import replace
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

paths = sys.path[:]
try:
    sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'deployment/gentoo/r7'))
    import assets as a
    import identity
finally:
    sys.path[:] = paths


def elf_bytes(*,kind=3,interp=None,needed=(),soname=None,extra=()):
    """Inert well-formed subset fixture, not executable program code."""
    raw=bytearray(4096);raw[:16]=b'\x7fELF\x02\x01\x01'+bytes(9)
    strings=bytearray(b'\0');tags=[]
    for tag,n in [(1,n) for n in needed]+([(14,soname)] if soname else []):
        tags.append((tag,len(strings)));strings.extend(n.encode()+b'\0')
    tags += [(5,0x400400),(10,len(strings)),*extra,(0,0)]
    struct.pack_into('<HHIQQQIHHHHHH',raw,16,kind,62,1,0x400100 if interp or kind==2 else 0,64,0,0,64,56,2+bool(interp),0,0,0)
    struct.pack_into('<IIQQQQQQ',raw,64,1,5,0,0x400000,0,len(raw),len(raw),4096)
    struct.pack_into('<IIQQQQQQ',raw,120,2,4,0x300,0x400300,0,len(tags)*16,len(tags)*16,8)
    if interp:
        text=interp.encode()+b'\0';raw[0x200:0x200+len(text)]=text
        struct.pack_into('<IIQQQQQQ',raw,176,3,4,0x200,0x400200,0,len(text),len(text),1)
    for i,(tag,value) in enumerate(tags):struct.pack_into('<qQ',raw,0x300+i*16,tag,value)
    raw[0x400:0x400+len(strings)]=strings
    return bytes(raw)


def unpack(raw):
    pos = 0
    rows = {}
    while True:
        if raw[pos:pos+6]!=b'070701':
            raise ValueError('format')
        h = [int(raw[i:i+8],16) for i in range(pos+6,pos+110,8)]
        if h[2] or h[3] or h[5] or h[4]!=1:
            raise ValueError('metadata')
        name = raw[pos+110:pos+109+h[11]].decode()
        pos = (pos+110+h[11]+3)&~3
        if name=='TRAILER!!!':
            if any(raw[pos:]) or len(raw)%512:
                raise ValueError('padding')
            return rows
        if name in rows:
            raise ValueError('duplicate')
        rows[name] = (h[1],raw[pos:pos+h[6]])
        pos = (pos+h[6]+3)&~3


class Assets(unittest.TestCase):
    def setUp(self):
        ld='/lib64/ld-linux-x86-64.so.2'
        exe=(0o555,elf_bytes(interp=ld,needed=('libc.so.6',)))
        self.base={'bin/sh':exe,'usr/bin/python3':exe,ld[1:]:(0o555,elf_bytes()),
                   'usr/lib64/libc.so.6':(0o555,elf_bytes(soname='libc.so.6'))}
        self.tools={'usr/bin/make':exe,'usr/bin/bwrap':(0o555,elf_bytes(interp=ld,needed=('libcap.so.2',))),
                    'usr/lib64/libcap.so.2':(0o555,elf_bytes(soname='libcap.so.2',needed=('libc.so.6',)))}
        self.status='Uid: 65534 65534 65534 65534\nGid: 65534 65534 65534 65534\nGroups:\n'+''.join(
            'Cap'+k+': 0\n' for k in ('Inh','Prm','Eff','Amb'))
        self.args=[self.status,'0::/sofia-worker/launcher','memory pids cpu','','12',12]

    def test_pair(self):
        raw,meta=a.assemble(self.base,self.tools)
        self.assertEqual((raw,meta),a.assemble(dict(reversed(list(self.base.items()))),self.tools))
        rows=unpack(raw)
        for name in ('init','usr/bin/make',a.ROOT+'/usr/bin/bwrap','run/sofia-r7/approval.json'):
            self.assertNotIn(name,rows)
        for name in ('usr/bin/bwrap',a.ROOT+'/usr/bin/make',a.ROOT+'/opt/sofia/worker_entry.py',
                     a.ROOT+'/usr/bin/python3','opt/sofia/r7/identity.py','opt/sofia/src/sofia/domain/__init__.py'):
            self.assertIn(name,rows)
        self.assertEqual(rows[a.INPUT+'/Makefile'],(0o100444,a.w.MAKEFILE))
        records=[]
        for path,(mode,data) in sorted(rows.items()):
            if path.startswith(a.ROOT+'/'):
                pair=[path[len(a.ROOT)+1:],'dir' if mode==0o40755 else 'file',mode&511]
                records.append(pair if mode==0o40755 else pair+[len(data),a.sha(data)])
        self.assertEqual(meta['rootfs'],a.sha(a.canonical(records)))

    def test_elf_rejections(self):
        for name in ('lib64/ld-linux-x86-64.so.2','usr/lib64/libc.so.6'):
            with self.assertRaises(ValueError):
                a.assemble({k:v for k,v in self.base.items() if k!=name},self.tools)
        with self.assertRaises(ValueError):
            a.assemble(dict(self.base,**{'lib64/libc.so.6':self.base['usr/lib64/libc.so.6']}),self.tools)
        for name in self.tools:
            with self.assertRaises(ValueError):
                a.assemble(self.base,{**self.tools,name:(0o555,b'bad')})

    def test_paths(self):
        for path in ('/x','a/../x','x//z','a/.x','a/./b'):
            with self.assertRaises(ValueError):
                a.layout({path:(0o444,b'x')})
        for mode in (0o777,0o4555,0o644):
            with self.assertRaises(ValueError):
                a.layout({'x':(mode,b'')})

    def test_pin(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'data'
            p.write_bytes(b'changed')
            with self.assertRaises(ValueError):
                a.read(p,'0'*64)
            q=p.with_name('link')
            q.symlink_to(p)
            with self.assertRaises(ValueError):
                a.read(q)

    def test_delegation(self):
        plan=a.delegation()
        self.assertFalse(plan['apply'])
        self.assertEqual(plan['parent_processes'],[])
        self.assertNotEqual(plan['agent']['uid'],plan['worker']['uid'])
        with patch.object(a.w,'CONFIG',replace(a.w.CONFIG,agent_uid=65534)), self.assertRaises(ValueError):
            a.delegation()
        with patch.object(a.w,'BOUNDS',(12,256,101,4096,16,33554432)), self.assertRaises(ValueError):
            a.delegation()

    def test_credentials(self):
        identity.validate(*self.args)
        for index,value in [(0,self.status.replace('65534','65533',1)),(0,self.status.replace('Groups:','Groups: 0')),
                            (0,self.status.replace('Eff: 0','Eff: 1')),(1,'0::/sofia-agent'),
                            (2,'memory cpu'),(3,'1'),(4,'12 13')]:
            args=self.args.copy()
            args[index]=value
            with self.assertRaises(ValueError):
                identity.validate(*args)

    def test_tool_drift(self):
        rows={'/'+k:dict(uid=0,mode='0o755',sha256=v) for k,v in a.TOOLS.items()}
        a.check_inventory(rows)
        for key,val in [('uid',65534),('mode','0o4755'),('sha256','0'*64)]:
            with patch.dict(rows['/usr/bin/make'],{key:val}),self.assertRaises(ValueError):
                a.check_inventory(rows)

    def test_inventory(self):
        spec=a.r5.check_lists(a.read(a.HERE.parent/'v4-candidate.json'),a.r5.r4.PLAN)
        self.assertEqual(len(spec['files']),641)
        a.layout({r['path']:(r['mode'],b'') for r in spec['files']})
        self.assertEqual(a.tree({'Makefile':(0o444,a.w.MAKEFILE)}),a.w.TREE)


if __name__=='__main__':
    unittest.main()
