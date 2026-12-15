"""Static checks for already digest-pinned v4 bytes and synthetic CPU vectors."""
import ast
from hashlib import sha256
from struct import unpack_from
from .protocol import ProtocolError, fields, integer
from .vm_guest_assets import canonical

SYS = "usr/lib/python3.14/_sysconfigdata__linux_x86_64-linux-gnu.py"
LIB = "usr/lib64/libpython3.14.so.1.0"
SOABI = "cpython-314-x86_64-linux-gnu"
ABI = dict(SOABI=SOABI, EXT_SUFFIX="."+SOABI+".so", SIZEOF_VOID_P=8,
           SIZEOF_LONG=8, Py_ENABLE_SHARED=1, MULTIARCH="x86_64-linux-gnu",
           VERSION="3.14", LDLIBRARY="libpython3.14.so", LIBDIR="/usr/lib64",
           Py_GIL_DISABLED=0, Py_DEBUG=0)
# Register order matches docs/validation/v0.11.8-r3/QEMU-Modell.md.
REGS = ("1_edx", "1_ecx", "7_0_ebx", "80000001_edx", "80000001_ecx")
MODELS = {
    "single": (0x078bfbfd, 0x80002001, 0, 0x2193fbfd, 5),
    "multiple": (0x178bfbfd, 0x80002001, 0, 0x2193fbfd, 7),
}


def compare_samples(samples):
    """Match only the five projected registers. Never attest a running CPU."""
    if type(samples) is not list or len(samples) != 2:
        raise ProtocolError("Two CPU rows required")
    matched = []
    for index, row in enumerate(samples):
        fields(row, ("vcpu", *REGS))
        integer(row["vcpu"], index, index)
        words = tuple(integer(row[k], 0, 0xffffffff) for k in REGS)
        matched.append(next((k for k, v in MODELS.items() if v == words), None))
    if not matched[0] or matched[0] != matched[1]:
        raise ProtocolError("Unexpected CPU model or inconsistent topology")
    return {"logical_cpus_per_package": matched[0], "cpu_verified": False}


def sysconfig_values(raw):
    if type(raw) is not bytes or len(raw) > 262144:
        raise ProtocolError("Invalid sysconfig size")
    try:
        stmt, = ast.parse(raw.decode("ascii")).body
        if (not isinstance(stmt, ast.Assign) or len(stmt.targets) != 1 or
                not isinstance(stmt.targets[0], ast.Name) or
                stmt.targets[0].id != "build_time_vars" or not isinstance(stmt.value, ast.Dict)):
            raise ProtocolError("Unexpected sysconfig structure")
        obj = ast.literal_eval(stmt.value)
        if len(obj) != len(stmt.value.keys):
            raise ProtocolError("Duplicate sysconfig key")
    except (SyntaxError, ValueError, TypeError, RecursionError):
        raise ProtocolError("Invalid sysconfig literals") from None
    for key, value in ABI.items():
        if type(obj.get(key)) is not type(value) or obj[key] != value:
            raise ProtocolError("Unexpected ABI field "+key)
    return {k:obj[k] for k in ABI}


def exports(raw):
    """Read ELF64 dynamic function definitions from a pinned, reviewed DSO."""
    if (len(raw) < 64 or raw[:7] != b"\x7fELF\x02\x01\x01" or
            unpack_from("<HH", raw, 16) != (3, 62)):
        raise ProtocolError("Expected x86-64 shared object")
    offset, = unpack_from("<Q", raw, 40)
    size, count = unpack_from("<HH", raw, 58)
    if size != 64 or not 1 <= count <= 4096 or offset + size*count > len(raw):
        raise ProtocolError("Bad section table")
    sections = [unpack_from("<IIQQQQIIQQ", raw, offset+i*size) for i in range(count)]
    tables = [s for s in sections if s[1] == 11]
    if len(tables) != 1:
        raise ProtocolError("Expected one dynamic symbol table")
    sym = tables[0]
    if sym[9] != 24 or sym[5] % 24 or sym[6] >= count or sym[5] > 24*100000:
        raise ProtocolError("Invalid dynamic symbols")
    strings = sections[sym[6]]
    if strings[1] != 3 or any(s[4]+s[5] > len(raw) for s in (sym, strings)):
        raise ProtocolError("Invalid symbol bounds")
    result = set()
    for pos in range(sym[4], sym[4]+sym[5], 24):
        name, info, other, idx, addr, length = unpack_from("<IBBHQQ", raw, pos)
        if info != 0x12 or other & 3 or idx == 0:
            continue
        if idx >= count or name >= strings[5]:
            raise ProtocolError("Invalid symbol index")
        sec = sections[idx]
        if (sec[1] != 1 or sec[4]+sec[5] > len(raw) or (sec[2] & 6) != 6 or
                not sec[3] <= addr < sec[3]+sec[5] or addr+length > sec[3]+sec[5]):
            raise ProtocolError("Invalid function section")
        start = strings[4]+name
        end = raw.find(b"\0", start, min(start+1024, strings[4]+strings[5]))
        if end < 0:
            raise ProtocolError("Unterminated symbol")
        result.add(raw[start:end])
    return result


def static_report(files, modules):
    values = sysconfig_values(files[SYS][1])
    symbols = exports(files[LIB][1])
    required = {b"Py_Initialize", b"Py_FinalizeEx", b"Py_GetVersion", b"PyLong_FromLong"}
    if not required <= symbols:
        raise ProtocolError("Missing libpython exports")
    entries = {}
    for module in modules:
        path = "usr/lib/python3.14/lib-dynload/"+module+values["EXT_SUFFIX"]
        expected = "PyInit_"+module
        if expected.encode("ascii") not in exports(files[path][1]):
            raise ProtocolError("Missing initializer for "+module)
        entries[module] = expected
    return dict(static_abi_fields=values, initializer_count=len(entries),
                initializer_map_sha256=sha256(canonical(entries)).hexdigest(),
                libpython_exports_checked=sorted(k.decode() for k in required),
                cpuid_expectations={k:dict(zip(REGS,v)) for k,v in MODELS.items()},
                cpuid_measured=False, guest_imports_executed=False)
