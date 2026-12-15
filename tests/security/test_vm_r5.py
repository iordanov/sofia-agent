"""Offline R5. Never execute a guest asset."""
import importlib.util
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace
from sofia.integration.protocol import ProtocolError

source = Path(__file__).resolve().parents[2]/"deployment/gentoo/r5/review.py"
spec = importlib.util.spec_from_file_location("offline_r5", source)
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)


class R5(unittest.TestCase):
    def setUp(self):
        self.names = sorted("m"+str(i) for i in range(62))

    def test_inventory(self):
        self.assertEqual(r.module_data(self.names).decode().splitlines(),self.names)

    def test_name(self):
        for name in ("../x","a.b","x\n","123","é",True):
            self.assertRaises(ProtocolError,r.module_data,[name]+self.names[1:])

    def test_count(self):
        self.assertRaises(ProtocolError,r.module_data,self.names[:-1])

    def test_duplicate(self):
        self.assertRaises(ProtocolError,r.module_data,[self.names[1]]+self.names[1:])

    def test_order(self):
        self.assertRaises(ProtocolError,r.module_data,self.names[::-1])

    def test_console(self):
        raw=r.console(5)
        values=[int(raw[i:i+8],16) for i in range(6,110,8)]
        self.assertEqual(values,[5,stat.S_IFCHR|0o600,0,0,1,0,0,0,0,5,1,12,0])
        self.assertEqual(raw[110:].rstrip(b"\0"),b"dev/console")

    def test_mismatch(self):
        self.assertRaises(ProtocolError,r.init_pair,b"a",b"b")

    def test_bad_elf(self):
        self.assertRaises(ProtocolError,r.init_pair,b"bad",b"bad")

    def test_extra_dependency(self):
        fake=SimpleNamespace(kind=3,interpreter="/lib64/ld-linux-x86-64.so.2",
                             needed=("libc.so.6","other"),soname=None)
        with patch.object(r,"inspect_elf",return_value=fake):
            self.assertRaises(ProtocolError,r.init_pair,b"a",b"a")

    def test_wrong_base(self):
        with patch.object(r,"base_archive",return_value=b"other"):
            self.assertRaises(ProtocolError,r.candidate,{},b"",self.names,b"")

    def test_missing_cgroup(self):
        with patch.object(r,"directory",side_effect=FileNotFoundError()):
            self.assertFalse(r.caller_limits()["observed"])

    def test_directory_link(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"link"
            p.symlink_to(td)
            with self.assertRaises(ProtocolError),r.directory(p):
                self.fail()
