#!/usr/bin/env python3
"""Build/verify the source overlay and inert launch contract. Never starts QEMU."""
import json
from pathlib import Path
import shutil
from sofia.integration import vm_acceptance as vm
from sofia.integration.vm_initramfs import SCRIPTS, overlay, verify_overlay


def source_map(root):
    # Trusted checked-out development source, not a project or external archive.
    paths=sorted((root/'src/sofia').rglob('*.py'))
    paths.extend(root/'deployment/gentoo'/s for s in SCRIPTS)
    files={}
    for path in paths:
        rel=path.relative_to(root)
        if any((root.joinpath(*rel.parts[:i])).is_symlink() for i in range(1,len(rel.parts)+1)) or not path.is_file():
            raise ValueError('Unexpected source type')
        files[rel.as_posix()]=path.read_bytes()
    return files


def main():
    root=Path(__file__).resolve().parents[2]
    files=source_map(root);raw=overlay(files)
    assert verify_overlay(raw)==files
    # Inert placeholders are not bootable assets and deliberately never launched.
    c=vm.contract(b'not-a-kernel',b'base',raw,'0'*64)
    with vm.prepare(c,b'not-a-kernel',b'base',raw) as launch:
        argv=launch.argv();ticket,case,digest=vm.guest_context(argv[-1])
        assert ticket.raw==c.ticket.raw and case==c.data['case'] and digest==c.digest
    print(json.dumps({'source_files':len(files),'source_overlay_sha256':vm._sha(raw),
        'source_overlay_verified':True,'boot_fd_binding_verified':True,'qemu_present':shutil.which('qemu-system-x86_64') is not None,
        'boot_assets_real':False,'vm_started':False,'mount_performed':False,'live_enabled':False,'execution_enabled':False},indent=2,sort_keys=True))
    return 0


if __name__=='__main__':raise SystemExit(main())
