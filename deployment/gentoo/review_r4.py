"""Read-only inventory of the external r3 v4 inbox. No execution options."""
import argparse
import os
from pathlib import Path
from sofia.integration.vm_guest_assets import canonical
from sofia.integration.vm_offline_r4 import assess


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("inbox", type=Path)
    parser.add_argument("--kernel-root", type=Path)
    args = parser.parse_args()
    path = args.inbox.absolute()
    if os.geteuid() == 0 or path.resolve(strict=True) != path:
        raise SystemExit("Direct inbox path and nonroot account required")
    raw = Path(__file__).with_name("v4-candidate.json").read_bytes()
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if args.kernel_root is None:
            result = assess(fd, raw)
        else:
            root = args.kernel_root.absolute()
            if root.resolve(strict=True) != root:
                raise SystemExit("Direct kernel directory required")
            kfd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                result = assess(fd, raw, kernel_fd=kfd, source_root=Path(__file__).resolve().parents[2])
            finally:
                os.close(kfd)
        print(canonical(result).decode("ascii"))
    finally:
        os.close(fd)


if __name__ == "__main__":
    main()
