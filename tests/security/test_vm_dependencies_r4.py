"""Small offline fixtures for the pinned runtime graph."""
import json
from pathlib import Path
from struct import pack
import unittest
from unittest.mock import patch
from sofia.integration import vm_dependencies_r4 as m
from sofia.integration.protocol import ProtocolError


def term(name="linux", cols=-1, magic=282, offset=0, pool=b"\r\0"):
    names = name.encode()+b"|test\0"
    header = pack("<6H",magic,len(names),0,1,3,len(pool))
    return (header+names+bytes(len(names)%2)+pack("<h" if magic==282 else "<i",cols)
            +pack("<hhh",-1,-2,offset)+pool)


class Dependencies(unittest.TestCase):
    def setUp(self):
        self.modules = list(m.DIRECT)
        nodes = {"bin/sh","usr/bin/python3"}
        edges = [[m.SSL,"DT_NEEDED",m.CRYPTO]]
        for k, targets in m.DIRECT.items():
            src = m.DYN+k+m.ABI["EXT_SUFFIX"]
            nodes.add(src)
            nodes.update(targets)
            edges.extend([src,"DT_NEEDED",t] for t in targets)
        self.graph = dict(elf_files=[dict(path=x) for x in sorted(nodes)], edges=edges)

    def rejected(self):
        self.assertRaises(ProtocolError,m.reachable,self.graph,self.modules)

    def test_graph(self):
        r = m.reachable(self.graph,self.modules)
        self.assertEqual(r["roots"],8)
        self.assertEqual(r["reached"],len(self.graph["elf_files"]))
        self.graph["edges"].reverse()
        self.assertEqual(r,m.reachable(self.graph,self.modules))

    def test_cycle(self):
        self.graph["edges"].append([m.CRYPTO,"DT_NEEDED",m.SSL])
        self.assertEqual(m.reachable(self.graph,self.modules)["roots"],8)

    def test_orphan(self):
        self.graph["elf_files"].append(dict(path="extra"))
        self.rejected()

    def test_unknown_node(self):
        self.graph["edges"].append([m.SSL,"DT_NEEDED","unknown"])
        self.rejected()

    def test_wrong_kind(self):
        self.graph["edges"][1][1] = "PT_INTERP"
        self.rejected()

    def test_ssl_edge(self):
        self.graph["edges"].pop(0)
        self.rejected()

    def test_repeat(self):
        self.modules.append("_ssl")
        self.rejected()

    def test_module_edge(self):
        self.graph["edges"].pop()
        self.rejected()

    def test_linux(self):
        self.assertIsNone(m.terminal(term(),"linux")["columns"])

    def test_wide(self):
        r=m.terminal(term("xterm-256color",80,542),"xterm-256color")
        self.assertEqual(r,dict(columns=80,cr=True,extension_bytes=0))

    def test_short(self):
        b=term()
        for i in range(len(b)):
            self.assertRaises(ProtocolError,m.terminal,b[:i],"linux")

    def test_alias(self):
        self.assertRaises(ProtocolError,m.terminal,term("other"),"linux")

    def test_offset(self):
        for off in (-3,-2,-1,2,32767):
            self.assertRaises(ProtocolError,m.terminal,term(offset=off),"linux")

    def test_carriage_return(self):
        for pool in (b"\r",b"\n\0",b"\0"):
            self.assertRaises(ProtocolError,m.terminal,term(pool=pool),"linux")

    def test_magic(self):
        self.assertRaises(ProtocolError,m.terminal,term(magic=0),"linux")

    def test_columns(self):
        self.assertRaises(ProtocolError,m.terminal,term(cols=80),"linux")

    def test_provider_missing(self):
        for key in m.PROVIDER:
            with patch.object(m,"exports",return_value={k.encode() for k in m.PROVIDER if k!=key}):
                self.assertRaises(ProtocolError,m.provider,{m.CRYPTO:(0,b"")})

    def test_provider_inventory(self):
        module="usr/lib64/ossl-modules/test.so"
        with patch.object(m,"exports",return_value={k.encode() for k in m.PROVIDER}):
            info=m.provider({m.CRYPTO:(0,b""),module:(0,b"")})
        self.assertEqual(info["external_modules"],[module])
        self.assertNotIn("openssl_provider_verified",info)

    def test_reference(self):
        ref=Path(__file__).resolve().parents[2]/"docs/validation/v0.11.8-r4/reference.json"
        data=json.loads(ref.read_bytes())
        graph=data["elf_reachability"]
        self.assertEqual((graph["roots"],graph["reached"]),(64,86))
        self.assertEqual(len(data["terminal_inventory"]),5)
        self.assertEqual(data["openssl_inventory"]["external_modules"],[])
        for name in ("runtime_dependency_closure_verified","certificate_chain_verified",
                     "dynamic_loading_tested","openssl_provider_verified","terminfo_runtime_verified"):
            self.assertIs(data[name],False)
