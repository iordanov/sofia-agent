"""Offline-only boot input rehearsal. No executable image is written."""
import os
import stat
from hashlib import sha256
from sofia.infrastructure.linux.filesystem import _open_beneath
from sofia.infrastructure.linux.sealed_tree import _stamp
from . import vm_acceptance as vm
from .protocol import ProtocolError
from .vm_initramfs import overlay, verify_overlay, SCRIPTS
from .vm_provision_runtime import kernel_pair
from .vm_runtime import INIT, base_archive

QEMU_PIN = "2fc86693f11ce17dc0a63f9373c318ae81e80bcc0c9d10b88a26d76db5b4cb8c"
INIT_PIN = "463299b8e37ce2f954a77f72c3387d15655d79d5a303aea679869c7f7f0adc93"


def read_asset(root, name, limit, digest):
    pin = _open_beneath(root, name)
    try:
        st = os.fstat(pin)
        if not stat.S_ISREG(st.st_mode) or not 0 < st.st_size <= limit:
            raise ProtocolError("Invalid kernel input")
        with open(f"/proc/self/fd/{pin}", "rb") as stream:
            raw = stream.read(limit+1)
        if (_stamp(st) != _stamp(os.fstat(pin)) or len(raw) != st.st_size or
                sha256(raw).hexdigest() != digest):
            raise ProtocolError("Kernel input mismatch")
        return raw
    finally:
        os.close(pin)


def source_layer(root):
    paths = sorted((root/"src/sofia").rglob("*.py"))
    paths.extend(root/"deployment/gentoo"/s for s in SCRIPTS)
    sources = {}
    for p in paths:
        if p.resolve(strict=True) != p or not p.is_file():
            raise ProtocolError("Direct source paths required")
        sources[p.relative_to(root).as_posix()] = p.read_bytes()
    layer = overlay(sources)
    verify_overlay(layer)
    return layer, len(sources)


def rehearse(kernel_fd, spec, files, source_root, base_digest):
    if vm.LIVE_VM_ENABLED is not False or sha256(INIT).hexdigest() != INIT_PIN:
        raise ProtocolError("Unexpected boot gate")
    configs, images = [], []
    for label in ("build-A/", "build-B/"):
        configs.append(read_asset(kernel_fd, label+".config", 2**21, spec["kernel_config_sha256"]))
        images.append(read_asset(kernel_fd, label+"arch/x86/boot/bzImage", 15045632, spec["kernel_sha256"]))
    pair = kernel_pair(*configs, *images)
    base = base_archive(files)
    if sha256(base).hexdigest() != base_digest:
        raise ProtocolError("Base mismatch")
    layer, count = source_layer(source_root)
    contract = vm.contract(images[0], base, layer, QEMU_PIN, host_seconds=180, guest_seconds=60)
    data = contract.data
    if data["execution_enabled"] is not False or data["live_enabled"] is not False:
        raise ProtocolError("Offline only")
    return dict(kernel_pair=pair, assets=data["boot"], overlay_sources=count,
                qemu_expected_sha256=QEMU_PIN, qemu_binary_checked=False,
                host_seconds=data["host_seconds"], guest_seconds=contract.ticket.data["seconds"],
                boot_authorized=False, image_written=False, init_inert=True,
                pending=["operational_init","runtime_closure","independent_review",
                         "host_isolation","cpu_and_abi","boot_acceptance"])
