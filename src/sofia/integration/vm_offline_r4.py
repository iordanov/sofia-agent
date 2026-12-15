"""Offline-only v4 inventory and diagnostic plan. No runtime entry point."""
import os
import stat
from hashlib import sha256

from sofia.infrastructure.linux.filesystem import _open_beneath
from sofia.infrastructure.linux.sealed_tree import _stamp
from . import vm_acceptance
from .protocol import ProtocolError
from .vm_candidate_review import check_lists
from .vm_elf import review_files
from .vm_guest_assets import canonical, review_stage, _private
from .vm_runtime import INIT
from .vm_abi_r4 import static_report
from .vm_dependencies_r4 import dependencies
from .vm_limits_r4 import model_report

PLAN = "d409f7684437523a809c02c3a0f9dee4facebe5106f943aa9018c35f620a24cb"
MANIFEST = "58753e73754bb5f08ef9d163b7ea2b5a3c8c483bc5d2ae8b973ecb5602ca88b5"
BASE = "761b38f2c612c6761d7f960f6d5d9aee3fca55708fe52ed04830e03d7ba6ac12"
OPTIONS = "4330227961904c5155243b42a9d45cf48c64b6290575b3ec96020a07489f7ba9"
TERMS = ("dumb", "vt100", "linux", "xterm", "xterm-256color")
SUFFIX = ".cpython-314-x86_64-linux-gnu.so"


def inventory(fd, rows):
    """Scan only expected directories. Never open unexpected objects for reading."""
    names = {"": set()}
    for row in rows:
        path = row["package"] + "/" + row["source"]
        parent = ""
        for part in path.split("/"):
            if part in ("", ".", ".."):
                raise ProtocolError("Invalid component")
            names.setdefault(parent, set()).add(part)
            parent = (parent + "/" + part).lstrip("/")
    stamps = {}
    def scan(directory, prefix):
        st = os.fstat(directory)
        if st.st_uid != os.geteuid() or st.st_mode & 0o022:
            raise ProtocolError("Unsafe inbox directory")
        stamps[prefix] = _stamp(st)
        pending = names[prefix].copy()
        with os.scandir(directory) as entries:
            for entry in entries:
                if entry.name not in pending:
                    raise ProtocolError("Unexpected inbox entry")
                pending.remove(entry.name)
                path = (prefix + "/" + entry.name).lstrip("/")
                info = os.stat(entry.name, dir_fd=directory, follow_symlinks=False)
                if path in names:
                    if not stat.S_ISDIR(info.st_mode):
                        raise ProtocolError("Expected directory")
                    pin = _open_beneath(fd, path)
                    try:
                        child = os.open(f"/proc/self/fd/{pin}", os.O_RDONLY | os.O_DIRECTORY)
                        try:
                            if _stamp(os.fstat(child)) != _stamp(info):
                                raise ProtocolError("Directory replaced")
                            scan(child, path)
                        finally:
                            os.close(child)
                    finally:
                        os.close(pin)
                elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                    stamps[path] = _stamp(info)
                else:
                    raise ProtocolError("Unexpected file type or link")
        if pending or _stamp(os.fstat(directory)) != stamps[prefix]:
            raise ProtocolError("Incomplete or unstable inbox")
    _private(fd)
    scan(fd, "")
    return stamps


def diagnostic_plan(files):
    if vm_acceptance.LIVE_VM_ENABLED is not False or sha256(
            canonical(list(vm_acceptance.QEMU_FIXED))).hexdigest() != OPTIONS:
        raise ProtocolError("Unexpected VM policy")
    modules = sorted(p.rsplit("/", 1)[1][:-len(SUFFIX)] for p in files
                     if p.startswith("usr/lib/python3.14/lib-dynload/") and p.endswith(SUFFIX))
    required = {"_decimal", "_ssl", "_hashlib", "_sqlite3", "_curses", "_zstd", "_ctypes"}
    if len(modules) != 62 or not required.issubset(modules):
        raise ProtocolError("Unexpected native modules")
    for term in TERMS:
        data = files[f"usr/lib/terminfo/{term[0]}/{term}"][1]
        if len(data) < 12 or data[:2] not in (b"\x1a\x01", b"\x1e\x02"):
            raise ProtocolError("Bad terminfo header")
    return dict(cpu="qemu64", machine="q35", accelerator="tcg", memory_mib=1024,
                vcpus=2, network=False, qemu_options_sha256=OPTIONS,
                cpuid_samples=["1:0", "7:0", "80000001:0"], modules=modules,
                terms=list(TERMS), terminfo="/usr/lib/terminfo", separate_process_per_term=True,
                init_sha256=sha256(INIT).hexdigest(), init_inert=True,
                diagnostic_sources_in_base=False, qemu_invoked=False,
                terminfo_runtime_verified=False, openssl_provider_verified=False,
                cpu_verified=False, abi_verified=False, independent_review=False)


def assess(fd, raw, *, kernel_fd=None, source_root=None):
    spec = check_lists(raw, PLAN)
    before = inventory(fd, spec["files"])
    files, _, result = review_stage(fd, spec, PLAN)
    if inventory(fd, spec["files"]) != before:
        raise ProtocolError("Inbox changed across review")
    graph = review_files(files, executables=("bin/sh", "usr/bin/python3"))
    if (result["runtime_manifest_sha256"], result["candidate_base_sha256"],
            len(files), result["elf_files"], len(graph["edges"])) != (MANIFEST, BASE, 641, 86, 128):
        raise ProtocolError("Unexpected reconstruction")
    plan = diagnostic_plan(files)
    details = static_report(files, plan["modules"])
    if kernel_fd is not None:
        from .vm_boot_review_r4 import rehearse
        details["boot_rehearsal"] = rehearse(kernel_fd, spec, files, source_root, BASE)
    return dict(result, profile="r4-offline-draft", exact_inventory=True,
                package_groups=len(spec["packages"]), elf_edges=128, **plan, **details,
                watchdog_model=model_report(), **dependencies(files, graph, plan))
