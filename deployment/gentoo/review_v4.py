"""Recheck the known v4 inbox without writing or starting a guest."""
import argparse
import os
from pathlib import Path

from sofia.integration.vm_candidate_review import inspect_candidate
from sofia.integration.vm_guest_assets import canonical
from sofia.integration.protocol import ProtocolError

PLAN = "d409f7684437523a809c02c3a0f9dee4facebe5106f943aa9018c35f620a24cb"
MANIFEST = "58753e73754bb5f08ef9d163b7ea2b5a3c8c483bc5d2ae8b973ecb5602ca88b5"
BASE = "761b38f2c612c6761d7f960f6d5d9aee3fca55708fe52ed04830e03d7ba6ac12"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inbox", type=Path)
    path = parser.parse_args().inbox.absolute()
    if os.geteuid() == 0 or path.resolve(strict=True) != path:
        raise SystemExit("Use an unprivileged account and a direct inbox path")
    plan = Path(__file__).resolve().with_name("v4-candidate.json").read_bytes()
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        result = inspect_candidate(fd, plan, PLAN)
    finally:
        os.close(fd)
    if (result["runtime_manifest_sha256"] != MANIFEST or
            result["candidate_base_sha256"] != BASE):
        raise ProtocolError("Unexpected v4 reconstruction")
    print(canonical(result).decode("ascii"))


if __name__ == "__main__":
    main()
