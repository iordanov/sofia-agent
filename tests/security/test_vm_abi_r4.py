"""Offline vectors only. No CPUID, shared library loading or VM."""
from pathlib import Path
import json
import unittest
from struct import pack_into
from sofia.integration import vm_abi_r4 as m
from sofia.integration.protocol import ProtocolError

REF = Path(__file__).resolve().parents[2]/"docs/validation/v0.11.8-r4/reference.json"


def rows(multi=False):
    return [dict(vcpu=i, **{"1_edx":0x178bfbfd if multi else 0x078bfbfd,
                 "1_ecx":0x80002001, "7_0_ebx":0, "80000001_edx":0x2193fbfd,
                 "80000001_ecx":7 if multi else 5}) for i in range(2)]


def dso():
    b = bytearray(400)
    b[:7] = b"\x7fELF\x02\x01\x01"
    pack_into("<HH", b, 16, 3, 62)
    pack_into("<Q", b, 40, 64)
    pack_into("<HH", b, 58, 64, 4)
    pack_into("<IIQQQQIIQQ", b, 128, 0,11,2,0,320,48,2,0,8,24)
    pack_into("<IIQQQQIIQQ", b, 192, 0,3,2,0,368,16,0,0,1,0)
    pack_into("<IIQQQQIIQQ", b, 256, 0,1,6,4096,384,16,0,0,1,0)
    pack_into("<IBBHQQ", b, 344, 1,18,0,3,4096,1)
    b[369:377] = b"PyInit_x"
    return b


class OfflineABI(unittest.TestCase):
    def test_single(self):
        self.assertEqual(m.compare_samples(rows()), dict(logical_cpus_per_package="single",cpu_verified=False))

    def test_multiple(self):
        self.assertEqual(m.compare_samples(rows(True))["logical_cpus_per_package"], "multiple")

    def test_missing_cpu(self):
        self.assertRaises(ProtocolError,m.compare_samples,rows()[:1])

    def test_duplicate_cpu(self):
        self.assertRaises(ProtocolError,m.compare_samples,[rows()[0]]*2)

    def test_mixed(self):
        self.assertRaises(ProtocolError,m.compare_samples,[rows()[0],rows(True)[1]])

    def test_registers(self):
        for key in m.REGS:
            for bit in range(32):
                data = rows()
                data[1][key] ^= 1 << bit
                self.assertRaises(ProtocolError,m.compare_samples,data)

    def test_bad_types(self):
        for value in (False,0.0,"0",-1,2**32):
            data = rows()
            data[0]["7_0_ebx"] = value
            self.assertRaises(ProtocolError,m.compare_samples,data)

    def test_claim(self):
        data = rows()
        data[0]["cpu_verified"] = True
        self.assertRaises(ProtocolError,m.compare_samples,data)

    def test_sysconfig(self):
        self.assertEqual(m.sysconfig_values(("build_time_vars="+repr(m.ABI)).encode()),m.ABI)

    def test_missing_field(self):
        for key in m.ABI:
            obj = m.ABI.copy()
            del obj[key]
            self.assertRaises(ProtocolError,m.sysconfig_values,("build_time_vars="+repr(obj)).encode())

    def test_wrong_width(self):
        for value in (4,8.0,True):
            obj = dict(m.ABI,SIZEOF_VOID_P=value)
            self.assertRaises(ProtocolError,m.sysconfig_values,("build_time_vars="+repr(obj)).encode())

    def test_not_literal(self):
        for raw in (b"build_time_vars=dict()",b"x=1;y=2",b"build_time_vars={'a':1,'a':2}",b""):
            self.assertRaises(ProtocolError,m.sysconfig_values,raw)

    def test_export(self):
        self.assertEqual(m.exports(bytes(dso())),{b"PyInit_x"})

    def test_truncated(self):
        for n in range(400):
            self.assertRaises(ProtocolError,m.exports,bytes(dso()[:n]))

    def test_symbol_class(self):
        for offset, value in ((348,17),(349,2),(350,0)):
            b = dso()
            b[offset] = value
            self.assertFalse(m.exports(bytes(b)))

    def test_bad_elf(self):
        for offset in (4,18,40,58,60,132,168,184,196,264,344,350,352):
            b = dso()
            b[offset] = 255
            if offset == 264:
                b[offset] = 2
            self.assertRaises(ProtocolError,m.exports,bytes(b))

    def test_bad_string(self):
        b = dso()
        b[369:384] = b"x"*15
        self.assertRaises(ProtocolError,m.exports,bytes(b))

    def test_reference(self):
        data = json.loads(REF.read_bytes())
        self.assertEqual(data["initializer_count"],62)
        self.assertEqual(data["static_abi_fields"],m.ABI)
        for key in ("cpu_verified","abi_verified","guest_imports_executed","cpuid_measured",
                    "live_enabled","execution_enabled","vm_started","boot_verified"):
            self.assertIs(data[key],False)

    def test_missing_initializer(self):
        from unittest.mock import patch
        files = {m.SYS:(0,("build_time_vars="+repr(m.ABI)).encode()),m.LIB:(0,b"lib"),
                 "usr/lib/python3.14/lib-dynload/x"+m.ABI["EXT_SUFFIX"]:(0,b"module")}
        required = {b"Py_Initialize",b"Py_FinalizeEx",b"Py_GetVersion",b"PyLong_FromLong"}
        with patch.object(m,"exports",side_effect=[required,{b"PyInit_y"}]):
            self.assertRaisesRegex(ProtocolError,"initializer",m.static_report,files,["x"])
