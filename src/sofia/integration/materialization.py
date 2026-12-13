"""Physical byte review for an offline JobBinding, never an execution grant.

A second exact digest approval binds the actual captured files and proposed
launcher configuration. Only the local admission ledger may register this review; no live launcher.
"""
from dataclasses import dataclass
from pathlib import Path
import re
from sofia.domain import Digest
from sofia.application.security.rules import safe_argv
from sofia.adapters.outbound.development.manifest import canonical, decode_snapshot
from sofia.infrastructure.linux.sealed_tree import SealedTree, seal_snapshot_files
from sofia.infrastructure.linux.sandbox import WorkerConfig, Limits, command, _controls, _ATTACH
from .job_contract import JobBinding, verify_inputs, toolchain_manifest
from .protocol import ProtocolError


def seal_virtual_snapshot(raw, expected):
    if type(raw) is not bytes or type(expected) is not Digest or Digest.of(raw) != expected:
        raise ProtocolError('Snapshot bytes not approved')
    return seal_snapshot_files(decode_snapshot(raw))


def physical_toolchain(argv, rootfs):
    """Produce the existing v1 descriptor using a complete physical inventory."""
    if type(rootfs) is not SealedTree or not safe_argv(argv):
        raise ProtocolError('Physical toolchain required')
    executable = _executable(rootfs, argv[0].removeprefix('/'))
    return toolchain_manifest(argv, Digest(rootfs.digest), Digest(executable.sha256))


def _executable(tree, path):
    item = tree.entry(path)
    if item is None or item.size is None or item.mode & 0o005 != 0o005 or item.size == 0:
        raise ProtocolError('Readable executable missing')
    # Read from the sealed payload, not the original filesystem pathname.
    tree.read(path)
    return item


def _file(tree, path):
    item = tree.entry(path)
    if item is None or item.size is None or not item.size or not item.mode & 0o004:
        raise ProtocolError('Readable required file missing')
    tree.read(path)
    return item


def _under(path, base):
    if (type(path) is not type(Path()) or not path.is_absolute() or path == Path(base) or
            not path.is_relative_to(Path(base)) or len(str(path)) > 1024 or
            any(not re.fullmatch(r'[A-Za-z0-9_+-][A-Za-z0-9_+.-]{0,254}', p, re.ASCII) for p in path.parts[1:])):
        raise ProtocolError('Unapproved sandbox location')
    return str(path)


@dataclass(frozen=True, slots=True)
class PhysicalReview:
    """Review bytes only. No PASS, receipt, dispatch, or runnable capability."""
    raw: bytes

    @property
    def digest(self):
        return Digest.of(self.raw)


def prepare_review(job, snapshot_bytes, snapshot, rootfs, launchers, toolchain, sandbox, config):
    """Bind precise proposed worker command and actual sealed file inventories.

    Launch paths are proposed destinations, not verified live mount sources.
    The future executor must mount from a trusted immutable physical image and
    revalidate fences; this module never creates a subprocess or an IPC grant.
    """
    if (type(job) is not JobBinding or type(config) is not WorkerConfig or
            any(type(t) is not SealedTree for t in (snapshot, rootfs, launchers))):
        raise ProtocolError('Strict offline materialization inputs required')
    verify_inputs(job, snapshot_bytes, toolchain, sandbox)
    o = job.data
    argv = tuple(o['argv'])
    with seal_virtual_snapshot(snapshot_bytes, Digest(o['snapshot'])) as reference:
        if snapshot.digest != reference.digest:
            raise ProtocolError('Physical snapshot mismatch')
    if physical_toolchain(argv, rootfs) != toolchain:
        raise ProtocolError('Physical toolchain mismatch')
    _executable(rootfs, 'usr/bin/python3')
    _file(rootfs, 'opt/sofia/worker_entry.py')
    # These are replaced by the future mount plan; do not hide existing content.
    for path in ('input', 'work', 'proc', 'dev'):
        entry = rootfs.entry(path)
        if entry is None or entry.size is not None or any(e.path.startswith(path + '/') for e in rootfs.entries):
            raise ProtocolError('Missing or nonempty sandbox mountpoint')
    for path in ('bwrap', 'python3'):
        _executable(launchers, path)
    if {e.path for e in launchers.entries} != {'bwrap','python3'}:
        raise ProtocolError('Unexpected host launcher inventory')
    if (any(type(v) is not int or not 1 <= v <= 2**31-1 for v in
            (config.agent_uid, config.worker_uid, config.worker_gid)) or config.agent_uid == config.worker_uid):
        raise ProtocolError('Distinct nonroot identities required')
    root = _under(config.rootfs, '/var/lib/sofia/worker-images')
    source = _under(config.snapshot, '/var/lib/sofia/worker-inputs')
    cgroup = _under(config.cgroup, '/sys/fs/cgroup')
    if config.bubblewrap != Path('/usr/bin/bwrap') or config.snapshot_sha256 != snapshot.digest:
        raise ProtocolError('Physical configuration mismatch')
    limits = Limits(*o['limits'])
    cmd = command(config, argv, limits)
    record = {'version': 1, 'execution_enabled': False, 'job': job.digest.value,
        'snapshot_manifest': snapshot.digest, 'rootfs_manifest': rootfs.digest,
        'launcher_manifest': launchers.digest, 'toolchain': o['toolchain'], 'sandbox': o['sandbox'],
        'agent_uid': config.agent_uid, 'worker_uid': config.worker_uid, 'worker_gid': config.worker_gid,
        'rootfs_destination': root, 'snapshot_destination': source, 'cgroup_parent': cgroup,
        'launcher_path': str(config.bubblewrap), 'bootstrap_path': '/usr/bin/python3',
        'bootstrap_code': Digest.of(_ATTACH.encode('utf-8')).value,
        'bootstrap_argv_prefix': ['/usr/bin/python3','-I','-S','-c'],
        'bootstrap_env': {'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'}, 'cwd': '/',
        'command': list(cmd), 'cgroup_controls': _controls(limits), 'limits': o['limits'],
        'mount_sources_verified_live': False, 'fence_verified_live': False}
    return PhysicalReview(canonical(record))


def verify_approved_review(approved, *args):
    """Recompute exact review; caller supplies independent trusted approval digest.

    This is not a user authentication mechanism and cannot authorize execution.
    """
    if type(approved) is not Digest:
        raise ProtocolError('Independent physical review approval required')
    review = prepare_review(*args)
    if review.digest != approved:
        raise ProtocolError('Physical review approval mismatch')
    return review


def prepare_mount_sources(approved_review, job, snapshot_bytes, snapshot, rootfs, launchers, toolchain, sandbox, config):
    """Revalidate review, then create sealed deterministic archive *inputs*.

    Returns owned descriptors and an exact preparation record. Neither the
    archives nor this digest are mountable images or authority to execute.
    Caller must close the bundle. VM must build and independently attest an
    actual immutable image and bind that image to a new approval before use.
    """
    from .mount_contract import mount_preparation_record
    from sofia.infrastructure.linux.mount_sources import prepare_archives
    review=verify_approved_review(approved_review,job,snapshot_bytes,snapshot,rootfs,launchers,toolchain,sandbox,config)
    bundle=prepare_archives(snapshot,rootfs)
    try:
        record=mount_preparation_record(review,bundle)
        return bundle,record
    except BaseException:
        bundle.close(); raise
