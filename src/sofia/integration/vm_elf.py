"""Bounded, non-executing ELF64 dependency review for the offline VM runtime.

This is deliberately not a dynamic loader. It resolves only direct DT_NEEDED
names within explicitly inventoried files, with no search-path overrides.
Symbol versions, relocations, CPU features, dlopen, NSS, firmware and loader
semantics require independent review and later guest tests.
"""
from dataclasses import dataclass
import hashlib
import re
import struct
from .protocol import ProtocolError
from .vm_runtime import _path, _validated, verify_base

MAX_ELF = 128 * 1024**2
MAX_PH = 256
MAX_DYNAMIC = 4096
LIB_DIRS = ('lib', 'lib64', 'usr/lib', 'usr/lib64')
_NAME = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.+-]{0,254}')
# Search path and loader-injected dependency mechanisms are not supported.
_FORBIDDEN = {15, 29, 0x6ffffdfc, 0x6ffffdfd, 0x6ffffefa, 0x6ffffefb, 0x6ffffefc, 0x7ffffffd, 0x7fffffff}


@dataclass(frozen=True, slots=True)
class ELF:
    kind: int
    interpreter: str | None
    needed: tuple[str, ...]
    soname: str | None


def _fail():
    raise ProtocolError('Unsupported or malformed x86_64 ELF')


def inspect_elf(raw):
    """Strict little-endian ELF64 program-header/dynamic-table subset."""
    if type(raw) is not bytes or not 64 <= len(raw) <= MAX_ELF:
        _fail()
    if raw[:7] != b'\x7fELF\x02\x01\x01':
        _fail()
    kind, machine, version, entry, phoff, _, _, ehsize, phsize, phnum, *_ = struct.unpack_from('<HHIQQQIHHHHHH', raw, 16)
    if (kind not in (2, 3) or machine != 62 or version != 1 or ehsize != 64 or phsize != 56 or
            not 1 <= phnum <= MAX_PH or phoff < 64 or phoff+phnum*phsize > len(raw)):
        _fail()
    loads = []; dynamic = None; interp = None
    for i in range(phnum):
        typ, flags, off, va, _, size, mem, align = struct.unpack_from('<IIQQQQQQ', raw, phoff+i*56)
        if off > len(raw) or size > len(raw)-off or va+mem >= 2**64:
            _fail()
        if typ == 1:
            if size > mem or (align > 1 and (align & (align-1) or off % align != va % align)):
                _fail()
            loads.append((va, size, off, mem, flags))
        elif typ == 2:
            if dynamic is not None or not 16 <= size <= MAX_DYNAMIC*16 or size % 16 or size > mem:
                _fail()
            dynamic = (off, va, size)
        elif typ == 3:
            if interp is not None or not 2 <= size <= 256:
                _fail()
            s = raw[off:off+size]
            if s[-1:] != b'\0' or b'\0' in s[:-1]:
                _fail()
            try:
                interp = s[:-1].decode('ascii')
                if not interp.startswith('/') or _path(interp[1:]) != interp[1:]:
                    _fail()
            except (UnicodeError, ProtocolError):
                _fail()
    if not loads or (kind == 2 and not entry) or (entry and not any(va <= entry < va+mem and flags & 1 for va, _, _, mem, flags in loads)):
        _fail()
    def mapped(address, size):
        matches = [off+address-va for va, n, off, _, _ in loads if va <= address and address+size <= va+n]
        if len(matches) != 1:
            _fail()
        return matches[0]
    if dynamic is None:
        if interp is not None:
            _fail()
        return ELF(kind, None, (), None)
    off, va, size = dynamic
    if mapped(va, size) != off:
        _fail()
    vals = {}; needed = []; ended = False
    for pos in range(off, off+size, 16):
        tag, val = struct.unpack_from('<qQ', raw, pos)
        if tag == 0:
            ended = True
            if val: _fail()
            continue
        if ended or tag in _FORBIDDEN or (tag == 0x6ffffffb and val & (0x800 | 0x1000000)):
            _fail()
        if tag == 1:
            needed.append(val)
        elif tag in (5, 10, 14):
            if tag in vals:
                _fail()
            vals[tag] = val
    if not ended:
        _fail()
    if not needed and 14 not in vals and 5 not in vals and 10 not in vals:
        return ELF(kind, interp, (), None)
    if not 0 < vals.get(10, 0) <= MAX_ELF or 5 not in vals:
        _fail()
    start = mapped(vals[5], vals[10]); stop = start+vals[10]
    if raw[start] != 0:
        _fail()
    def name(index):
        if not 0 < index < vals[10]:
            _fail()
        end = raw.find(b'\0', start+index, min(stop, start+index+256))
        if end < 0: _fail()
        try: s = raw[start+index:end].decode('ascii')
        except UnicodeError: _fail()
        if _NAME.fullmatch(s) is None or s in ('.', '..'):
            _fail()
        return s
    names = tuple(name(n) for n in needed)
    if len(set(names)) != len(names):
        _fail()
    return ELF(kind, interp, names, name(vals[14]) if 14 in vals else None)


def review_files(files, *, executables):
    """Review *all* ELF entries, not just reachable ones; no execution or ldd.

    Paths use guest-relative spelling, with no symlinks. Duplicate candidate
    library names are refused rather than guessing loader precedence.
    """
    if type(files) is not dict or not 0 < len(files) <= 8192 or type(executables) is not tuple or not executables:
        raise ProtocolError('Explicit ELF review inventory required')
    total = 0; elfs = {}
    for path, pair in files.items():
        _path(path)
        if type(pair) is not tuple or len(pair) != 2 or type(pair[0]) is not int or pair[0] not in (0o444, 0o555) or type(pair[1]) is not bytes:
            raise ProtocolError('Invalid ELF inventory entry')
        mode, raw = pair; total += len(raw)
        if total > MAX_ELF: raise ProtocolError('ELF inventory byte limit')
        if raw.startswith(b'\x7fELF'):
            elfs[path] = inspect_elf(raw)
        elif re.search(r'\.so(?:\.|$)', path.rsplit('/',1)[-1]):
            raise ProtocolError('Non-ELF shared object refused')
    for path in executables:
        if path not in elfs or files[path][0] != 0o555:
            raise ProtocolError('Missing ELF executable')
        # ET_DYN executable is PIE with a loader, not a bare shared object.
        if elfs[path].kind == 3 and elfs[path].interpreter is None:
            raise ProtocolError('PIE interpreter required')
    edges = []
    for path, obj in sorted(elfs.items()):
        if obj.interpreter is not None:
            target = obj.interpreter[1:]
            if target not in elfs or elfs[target].kind != 3 or elfs[target].interpreter is not None or files[target][0] != 0o555:
                raise ProtocolError('Missing or invalid exact ELF interpreter')
            edges.append([path, 'PT_INTERP', target])
        for name in obj.needed:
            candidates = [d+'/'+name for d in LIB_DIRS if d+'/'+name in elfs]
            if len(candidates) != 1:
                raise ProtocolError('Missing or ambiguous DT_NEEDED: '+name)
            target = candidates[0]; lib = elfs[target]
            if lib.kind != 3 or lib.soname not in (None, name) or (lib.interpreter is not None and lib.soname != name):
                raise ProtocolError('Invalid DT_NEEDED target')
            edges.append([path, 'DT_NEEDED', target])
    return {'elf_files': [{'path':p,'sha256':hashlib.sha256(files[p][1]).hexdigest(),
                           'interpreter':e.interpreter,'needed':list(e.needed),'soname':e.soname}
                          for p,e in sorted(elfs.items())], 'edges':edges,
            'static_graph_verified':True,'runtime_dependency_closure_verified':False,
            'boot_verified':False,'live_enabled':False,'execution_enabled':False}


def review_base(raw):
    files = verify_base(raw)
    _validated(files)
    return review_files(files, executables=('bin/sh','usr/bin/python3'))
