"""Static v4 dependency model over digest-checked files, no loader calls."""
from hashlib import sha256
from struct import unpack_from
from .protocol import ProtocolError
from .vm_guest_assets import canonical
from .vm_abi_r4 import exports, ABI

DYN = "usr/lib/python3.14/lib-dynload/"
CRYPTO = "usr/lib64/libcrypto.so.4"
SSL = "usr/lib64/libssl.so.4"
PROVIDER = ("OSSL_PROVIDER_available", "OSSL_PROVIDER_get0_name",
            "OSSL_PROVIDER_do_all", "EVP_MD_fetch", "EVP_MD_free")
DIRECT = {
    "_ssl": (SSL, CRYPTO),
    "_hashlib": (CRYPTO,),
    "_decimal": ("usr/lib64/libmpdec.so.4",),
    "_sqlite3": ("usr/lib64/libsqlite3.so.0",),
    "_ctypes": ("usr/lib64/libffi.so.8",),
    "_curses": ("usr/lib64/libncursesw.so.6", "usr/lib64/libtinfow.so.6"),
}


def terminal(raw, term):
    """Read the classic section. Extension bytes remain covered by the v4 hash."""
    if len(raw) < 12:
        raise ProtocolError("Short terminfo")
    magic, names, flags, numbers, strings, length = unpack_from("<6H", raw)
    width = {282: 2, 542: 4}.get(magic)
    if not width or names < 2 or not numbers or strings < 3:
        raise ProtocolError("Unexpected terminfo format")
    numeric = (12 + names + flags + 1) & ~1
    offsets = numeric + width*numbers
    pool = offsets + 2*strings
    end = pool + length
    if end > len(raw):
        raise ProtocolError("Truncated terminfo")
    aliases = raw[12:12+names]
    if (aliases[-1:] != b"\0" or b"\0" in aliases[:-1] or
            aliases[:-1].split(b"|")[0] != term.encode("ascii")):
        raise ProtocolError("Unexpected terminal name")
    cols = int.from_bytes(raw[numeric:numeric+width], "little", signed=True)
    if cols != (-1 if term == "linux" else 80):
        raise ProtocolError("Unexpected v4 terminal width")
    for idx in range(strings):
        offset, = unpack_from("<h", raw, offsets+idx*2)
        if offset in (-1, -2) and idx != 2:
            continue
        if not 0 <= offset < length or raw.find(b"\0", pool+offset, end) < 0:
            raise ProtocolError("Invalid terminfo offset")
        if idx == 2 and raw[pool+offset:pool+offset+2] != b"\r\0":
            raise ProtocolError("Unexpected cr capability")
    return dict(columns=None if cols == -1 else cols, cr=True,
                extension_bytes=len(raw)-end)


def reachable(graph, modules):
    nodes = {e["path"]: set() for e in graph["elf_files"]}
    needed = {p:set() for p in nodes}
    for source, kind, target in graph["edges"]:
        if source not in nodes or target not in nodes or kind not in ("DT_NEEDED", "PT_INTERP"):
            raise ProtocolError("Invalid edge")
        nodes[source].add(target)
        if kind == "DT_NEEDED":
            needed[source].add(target)
    roots = ["bin/sh", "usr/bin/python3"] + [DYN+m+ABI["EXT_SUFFIX"] for m in modules]
    if len(set(roots)) != len(roots) or not set(roots) <= nodes.keys():
        raise ProtocolError("Invalid runtime roots")
    for name, targets in DIRECT.items():
        path = DYN+name+ABI["EXT_SUFFIX"]
        if path not in roots or not set(targets) <= needed[path]:
            raise ProtocolError("Unexpected module dependency "+name)
    if CRYPTO not in needed[SSL]:
        raise ProtocolError("Missing SSL crypto edge")
    scopes = {}
    seen = set()
    for root in roots:
        found = set()
        pending = [root]
        while pending:
            item = pending.pop()
            if item not in found:
                found.add(item)
                pending.extend(nodes[item]-found)
        scopes[root] = sorted(found)
        seen.update(found)
    if seen != nodes.keys():
        raise ProtocolError("Unreachable ELF")
    return dict(roots=len(roots), reached=len(seen),
                scopes_sha256=sha256(canonical(scopes)).hexdigest())


def provider(files):
    symbols = exports(files[CRYPTO][1])
    if any(s.encode("ascii") not in symbols for s in PROVIDER):
        raise ProtocolError("Missing OpenSSL API")
    return dict(api=list(PROVIDER),
                external_modules=sorted(p for p in files if p.startswith("usr/lib64/ossl-modules/")),
                config_in_profile="etc/ssl/openssl.cnf" in files,
                cert_pem_in_profile="etc/ssl/cert.pem" in files)


def dependencies(files, graph, plan):
    terms = {t:terminal(files[f"usr/lib/terminfo/{t[0]}/{t}"][1], t) for t in plan["terms"]}
    return dict(elf_reachability=reachable(graph, plan["modules"]),
                openssl_inventory=provider(files), terminal_inventory=terms,
                dynamic_loading_tested=False, certificate_chain_verified=False)
