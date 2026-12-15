"""Read-only review of the r3 file-list convention. No execution or approval."""
from hashlib import sha256

from .protocol import ProtocolError
from .vm_guest_assets import canonical, decode_stage_plan, review_stage


def check_lists(raw, expected_sha256):
    """Check a separately pinned plan whose packages contain file-list hashes."""
    spec = decode_stage_plan(raw)
    if sha256(raw).hexdigest() != expected_sha256:
        raise ProtocolError("Unexpected candidate digest")
    groups = {}
    for entry in spec["files"]:
        groups.setdefault(entry["package"], []).append(entry)
    for name, entries in groups.items():
        if sha256(canonical(entries)).hexdigest() != spec["packages"][name]:
            raise ProtocolError("Candidate file-list digest mismatch")
    return spec


def inspect_candidate(inbox_fd, raw, expected_sha256):
    """Read the actual inbox using the existing restricted FD reader."""
    spec = check_lists(raw, expected_sha256)
    _, _, result = review_stage(inbox_fd, spec, expected_sha256)
    return dict(result, package_hash_kind="canonical_file_list_sha256",
                package_groups=len(spec["packages"]), independent_review=False,
                abi_verified=False, cpu_verified=False)
