"""No system manager, VM or guest execution in the standard suite."""
import importlib.util
import unittest
from pathlib import Path
from unittest.mock import patch
from sofia.integration.protocol import ProtocolError

path=Path(__file__).resolve().parents[2]/"deployment/gentoo/r6_preflight.py"
spec=importlib.util.spec_from_file_location("preflight",path)
r=importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)


def sample():
    return (b"R5 CPU 0 078bfbfd 80002001 00000000 2193fbfd 00000005\n"
            b"R5 CPU 1 078bfbfd 80002001 00000000 2193fbfd 00000005\n"+
            b"".join(f"R5 PROBE {i} 0\n".encode() for i in range(5))+b"R5 DIAGNOSTIC END 0\n")


class SerialReview(unittest.TestCase):
    def test_records(self):
        for raw in (sample(),sample().replace(b"\n",b"\r\n")):
            out=r.serial(raw)
            self.assertFalse(out["attested"])
            self.assertFalse(out["model"]["cpu_verified"])
            self.assertEqual(len(out["terms"]),5)

    def test_second_model(self):
        raw=sample().replace(b"078b",b"178b").replace(b"00000005",b"00000007")
        self.assertEqual(r.serial(raw)["model"]["logical_cpus_per_package"],"multiple")

    def test_mixed(self):
        self.assertRaises(ProtocolError,r.serial,sample().replace(b"078b",b"178b",1))

    def test_duplicate(self):
        self.assertRaises(ProtocolError,r.serial,sample().replace(b"CPU 1",b"CPU 0"))

    def test_status(self):
        for i in range(5):
            token=f"PROBE {i} 0".encode()
            self.assertRaises(ProtocolError,r.serial,sample().replace(token,token[:-1]+b"1"))

    def test_order(self):
        self.assertRaises(ProtocolError,r.serial,sample().replace(b"PROBE 2",b"PROBE 1"))

    def test_end(self):
        self.assertRaises(ProtocolError,r.serial,sample().replace(b"END 0",b"END 3"))

    def test_truncation(self):
        raw=sample()
        for i in range(len(raw)):
            self.assertRaises(ProtocolError,r.serial,raw[:i])

    def test_extra(self):
        for tail in (b"\n",sample(),b"x"*r.MAX_SERIAL+b"\n"):
            self.assertRaises(ProtocolError,r.serial,sample()+tail)

    def test_service_absent(self):
        with patch.object(r.subprocess,"Popen",side_effect=FileNotFoundError()):
            self.assertIn("error",r.attempt(r.service_check))

    def test_qemu_absent(self):
        with patch.object(r.os,"open",side_effect=FileNotFoundError()):
            self.assertIn("error",r.attempt(r.inventory))

    def test_child_syntax(self):
        compile(r.CHILD,"service","exec")
        self.assertIn("RuntimeMaxSec=4s",r.PROPS)
        self.assertIn("KillMode=control-group",r.PROPS)
