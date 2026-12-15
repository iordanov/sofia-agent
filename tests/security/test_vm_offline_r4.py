"""Synthetic inventory tests. No guest code or hypervisor."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from sofia.integration import vm_offline_r4 as r
from sofia.integration.protocol import ProtocolError

RAW = (Path(__file__).resolve().parents[2]/"deployment/gentoo/v4-candidate.json").read_bytes()


class OfflineR4(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.fd = os.open(tmp.name, os.O_DIRECTORY | os.O_RDONLY)
        self.addCleanup(os.close, self.fd)
        self.path = self.root/"pkg"/"sub"/"x"
        self.path.parent.mkdir(parents=True, mode=0o700)
        self.path.parent.parent.chmod(0o700)
        self.path.write_bytes(b"x")
        self.rows = [{"package":"pkg", "source":"sub/x"}]

    def scan(self):
        return r.inventory(self.fd, self.rows)

    def test_repeat(self):
        self.assertEqual(self.scan(), self.scan())
        self.assertEqual(len(self.scan()), 4)

    def test_extra_directory(self):
        (self.root/"extra").mkdir()
        self.assertRaises(ProtocolError, self.scan)

    def test_extra_nested(self):
        self.path.with_name(".extra").touch()
        self.assertRaises(ProtocolError, self.scan)

    def test_missing(self):
        self.path.unlink()
        self.assertRaises(ProtocolError, self.scan)

    def test_fifo(self):
        self.path.unlink()
        os.mkfifo(self.path)
        self.assertRaises(ProtocolError, self.scan)

    def test_symlink(self):
        self.path.unlink()
        self.path.symlink_to("absent")
        self.assertRaises(ProtocolError, self.scan)

    def test_linked_directory(self):
        self.path.unlink()
        self.path.parent.rmdir()
        self.path.parent.symlink_to("..")
        self.assertRaises(ProtocolError, self.scan)

    def test_hardlink(self):
        os.link(self.path, self.root/"copy")
        self.assertRaises(ProtocolError, self.scan)

    def test_writable_directory(self):
        self.path.parent.chmod(0o777)
        self.assertRaises(ProtocolError, self.scan)

    def test_traversal(self):
        self.rows[0]["source"] = "../x"
        self.assertRaises(ProtocolError, self.scan)

    def test_changed_plan(self):
        self.assertRaises(ProtocolError, r.assess, self.fd, RAW+b" ")

    def test_drift(self):
        with patch.object(r, "inventory", side_effect=[{}, {"x":1}]), \
             patch.object(r, "review_stage", return_value=({}, b"", {})):
            self.assertRaises(ProtocolError, r.assess, self.fd, RAW)

    def test_options(self):
        with patch.object(r.vm_acceptance, "QEMU_FIXED", ("-nic","user")):
            self.assertRaises(ProtocolError, r.diagnostic_plan, {})

    def test_gate(self):
        with patch.object(r.vm_acceptance, "LIVE_VM_ENABLED", True):
            self.assertRaises(ProtocolError, r.diagnostic_plan, {})

    def test_modules(self):
        self.assertRaises(ProtocolError, r.diagnostic_plan, {})

    def test_plan(self):
        files = {f["path"]:(f["mode"], b"\x1a\x01"+bytes(10)) for f in json.loads(RAW)["files"]}
        result = r.diagnostic_plan(files)
        self.assertEqual(len(result["modules"]), 62)
        self.assertFalse(result["qemu_invoked"] or result["abi_verified"] or result["cpu_verified"])
        files["usr/lib/terminfo/d/dumb"] = (0o444, b"bad")
        self.assertRaises(ProtocolError, r.diagnostic_plan, files)
