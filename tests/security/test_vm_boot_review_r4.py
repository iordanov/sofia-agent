"""Offline RC1 tests. No host configuration or guest execution."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from hashlib import sha256
from sofia.integration import vm_boot_review_r4 as m
from sofia.integration.protocol import ProtocolError

ROOT = Path(__file__).resolve().parents[2]
REPORT = json.loads((ROOT/"docs/validation/v0.11.8-r4/rc1.json").read_bytes())["boot_rehearsal"]


class Rehearsal(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)/"test"
        self.path.write_bytes(b"test")
        self.fd = os.open(tmp.name, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close,self.fd)

    def test_exact(self):
        self.assertEqual(m.read_asset(self.fd,"test",4,sha256(b"test").hexdigest()),b"test")

    def test_wrong_digest(self):
        self.assertRaises(ProtocolError,m.read_asset,self.fd,"test",4,"0"*64)

    def test_bound(self):
        self.assertRaises(ProtocolError,m.read_asset,self.fd,"test",3,"0"*64)

    def test_fifo(self):
        os.mkfifo(self.path.parent/"fifo")
        self.assertRaises(ProtocolError,m.read_asset,self.fd,"fifo",3,"0"*64)

    def test_symlink(self):
        (self.path.parent/"link").symlink_to("test")
        self.assertRaises(ProtocolError,m.read_asset,self.fd,"link",4,sha256(b"test").hexdigest())

    def test_gate(self):
        with patch.object(m.vm,"LIVE_VM_ENABLED",True):
            self.assertRaises(ProtocolError,m.rehearse,self.fd,{}, {},ROOT,"")

    def test_init(self):
        with patch.object(m,"INIT",b"other"):
            self.assertRaises(ProtocolError,m.rehearse,self.fd,{}, {},ROOT,"")

    def test_overlay(self):
        import shutil
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve()
            shutil.copytree(ROOT/'src',root/'src')
            for name in m.SCRIPTS:
                path=root/'deployment/gentoo'/name
                path.parent.mkdir(parents=True,exist_ok=True)
                shutil.copyfile(ROOT/'deployment/gentoo'/name,path)
            shutil.copyfile(ROOT/'deployment/gentoo/r7/history/sandbox.r6',
                            root/'src/sofia/infrastructure/linux/sandbox.py')
            layer,count=m.source_layer(root)
        self.assertEqual(count,REPORT["overlay_sources"])
        self.assertEqual(sha256(layer).hexdigest(),REPORT["assets"]["overlay"]["sha256"])

    def test_report(self):
        self.assertIs(REPORT["kernel_pair"]["repeat_bytes_equal"],True)
        self.assertIs(REPORT["init_inert"],True)
        for flag in ("boot_authorized","image_written","qemu_binary_checked"):
            self.assertIs(REPORT[flag],False)
        sizes=REPORT["assets"]
        self.assertEqual(sizes["base"]["bytes"]+sizes["overlay"]["bytes"],sizes["initrd"]["bytes"])

    def test_d63_overlay(self):
        layer,count=m.source_layer(ROOT)
        self.assertEqual(count,101)
        self.assertEqual(sha256(layer).hexdigest(),"5c8ffe3a84c1320bbbad3d7fabe85f78e63b75bb9e419592af82dd43f48aa99c")
