"""Read-only inspection of a separately provisioned disposable VM mount.

No mount/unmount, namespace creation, loop configuration, subprocess or job
execution is provided here. The privileged VM owner must ensure exclusivity of
namespace and loop state for the whole inspection; observations are not leases.
"""
from dataclasses import dataclass
import errno
import fcntl
import hashlib
import os
import platform
import re
import stat
import struct
from contextlib import ExitStack

from .filesystem import IsolationError
from .romfs_verify import verify_romfs
from .sealed_tree import SealedTree, capture_tree, _SEALS
from .romfs_image import MAX_IMAGE

MAX_MOUNTINFO = 4 * 1024 * 1024
MAX_MOUNTS = 8192
REQUIRED_FLAGS = frozenset(('ro', 'nosuid', 'nodev', 'noexec'))
# Linux UAPI, supported 64-bit x86_64/aarch64 ABI.
LOOP_GET_STATUS64 = 0x4C05
BLKROGET = 0x125E
BLKSSZGET = 0x1268
BLKGETSIZE64 = 0x80081272
NS_GET_NSTYPE = 0xB703
CLONE_NEWNS = 0x00020000
LOOP_FLAGS = 1 | 4  # READ_ONLY | AUTOCLEAR; no PARTSCAN or DIRECT_IO.


def _deny(message):
    raise IsolationError(message)


def _bounded(path, limit):
    with open(path, 'rb') as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        _deny('Kernel observation exceeds limit')
    return data


def _num(raw):
    if not re.fullmatch(rb'[0-9]{1,20}', raw):
        _deny('Invalid kernel numeric field')
    n = int(raw)
    if n > 2**64 - 1:
        _deny('Kernel numeric field overflow')
    return n


def _unescape(raw):
    # mountinfo encodes space, tab, newline and backslash as octal sequences.
    escapes = {b'040': b' ', b'011': b'\t', b'012': b'\n', b'134': b'\\'}
    result = bytearray()
    while raw:
        head, sep, rest = raw.partition(b'\\')
        result.extend(head)
        if not sep:
            break
        if rest[:3] not in escapes:
            _deny('Invalid mountinfo escape')
        result.extend(escapes[rest[:3]])
        raw = rest[3:]
    if b'\0' in result:
        _deny('Invalid kernel path')
    return os.fsdecode(bytes(result))


def _flags(raw):
    parts = raw.split(b',')
    if any(not x or b'\0' in x for x in parts) or len(parts) != len(set(parts)):
        _deny('Invalid mount flags')
    return frozenset(os.fsdecode(x) for x in parts)


@dataclass(frozen=True, slots=True)
class MountRecord:
    mount_id: int
    parent: int
    device: tuple[int, int]
    root: str
    target: str
    flags: frozenset[str]
    optional: tuple[str, ...]
    fstype: str
    source: str
    super_flags: frozenset[str]


def parse_mountinfo(raw):
    """Strict bounded parser, never follows the reported source pathname."""
    if type(raw) is not bytes or not raw or len(raw) > MAX_MOUNTINFO or not raw.endswith(b'\n'):
        _deny('Incomplete mount table')
    rows = raw[:-1].split(b'\n')
    if len(rows) > MAX_MOUNTS:
        _deny('Mount table limit')
    out = {}
    for line in rows:
        parts = line.split(b' ')
        if b'' in parts or parts.count(b'-') != 1:
            _deny('Malformed mount table')
        split = parts.index(b'-')
        if split < 6 or len(parts) != split + 4:
            _deny('Malformed mount table')
        i, parent = _num(parts[0]), _num(parts[1])
        dev = parts[2].split(b':')
        if len(dev) != 2 or not i or not parent or i in out:
            _deny('Invalid mount identity')
        device = tuple(map(_num, dev))
        root, target = _unescape(parts[3]), _unescape(parts[4])
        if not root.startswith('/') or not target.startswith('/'):
            _deny('Invalid mount path')
        out[i] = MountRecord(i, parent, device, root, target, _flags(parts[5]),
                             tuple(map(os.fsdecode, parts[6:split])),
                             os.fsdecode(parts[split+1]), _unescape(parts[split+2]),
                             _flags(parts[split+3]))
    return out


def _mountinfo():
    return parse_mountinfo(_bounded('/proc/thread-self/mountinfo', MAX_MOUNTINFO))


def mount_id(fd):
    data = _bounded(f'/proc/thread-self/fdinfo/{fd}', 65536)
    lines = [line.partition(b':')[2].strip() for line in data.splitlines()
             if line.startswith(b'mnt_id:')]
    if len(lines) != 1 or not _num(lines[0]):
        _deny('FD mount ID unavailable')
    return _num(lines[0])


def namespace_id(fd):
    if fcntl.ioctl(fd, NS_GET_NSTYPE) != CLONE_NEWNS:
        _deny('Mount namespace FD required')
    st = os.fstat(fd)
    return st.st_dev, st.st_ino


def verify_namespace(origin, current, records):
    """Pure policy over kernel-derived IDs and table. No namespace mutation."""
    if origin == current or not records or any(r.optional for r in records.values()):
        _deny('Independent fully private mount namespace required')
    # Reject cycles in the parent graph (a self-parent is allowed for namespace root).
    done = set()
    for r in records.values():
        visited = set()
        p = r.mount_id
        while p in records and p not in done and records[p].parent != p:
            if p in visited:
                _deny('Mount parent cycle')
            visited.add(p)
            p = records[p].parent
        done.update(visited)


def verify_mount_record(records, identity, target, device):
    r = records.get(identity)
    if (r is None or r.device != device or r.target != target or r.root != '/' or
            r.fstype != 'romfs' or r.optional or not REQUIRED_FLAGS <= r.flags or
            r.flags & {'rw','suid','dev','exec'} or 'ro' not in r.super_flags or
            'rw' in r.super_flags):
        _deny('Mount policy or identity mismatch')
    for other in records.values():
        if other.mount_id == identity:
            continue
        if (other.target == target or other.target.startswith(target + '/') or
                other.device == device or other.parent == identity):
            _deny('Stacked, nested or aliased mount denied')
    return r


@dataclass(frozen=True, slots=True)
class LoopRecord:
    backing_dev: int
    backing_inode: int
    backing_rdev: int
    offset: int
    size_limit: int
    number: int
    encryption: int
    key_size: int
    flags: int


def decode_loop_status(raw):
    if type(raw) is not bytes or len(raw) != 232:
        _deny('Invalid loop status ABI')
    return LoopRecord(*struct.unpack_from('=QQQQQIIII', raw))


def _readonly(fd):
    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    if flags & os.O_ACCMODE != os.O_RDONLY or flags & os.O_PATH:
        _deny('Readable read-only FD required')


def _loop_status(fd):
    buf = bytearray(232)
    fcntl.ioctl(fd, LOOP_GET_STATUS64, buf, True)
    return decode_loop_status(bytes(buf))


def _read_ioctl(fd, op, fmt):
    buf = bytearray(struct.calcsize(fmt))
    fcntl.ioctl(fd, op, buf, True)
    return struct.unpack(fmt, buf)[0]


def verify_loop_record(record, backing_dev, backing_inode, size, block_size, read_only):
    if (record.backing_dev != backing_dev or record.backing_inode != backing_inode or
            record.backing_rdev != 0 or record.offset != 0 or record.size_limit not in (0,size) or
            record.encryption != 0 or record.key_size != 0 or record.flags != LOOP_FLAGS or
            block_size != size or read_only != 1):
        _deny('Loop device is not exact read-only image mapping')


def _hash_exact(fd, size):
    if type(size) is not int or not 1024 <= size <= MAX_IMAGE or size % 1024:
        _deny('Invalid image size')
    h = hashlib.sha256()
    offset = 0
    while offset < size:
        n = min(65536, size-offset)
        data = os.pread(fd, n, offset)
        if len(data) != n:
            _deny('Incomplete block read')
        h.update(data)
        offset += n
    return h.hexdigest()


def verify_image_fd(fd, tree, sha256, size):
    _readonly(fd)
    result = verify_romfs(fd, tree, sha256)
    if result['bytes'] != size or not fcntl.fcntl(fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC:
        _deny('Image size or close-on-exec mismatch')
    return result


def verify_loop_fd(block_fd, image_fd, size, digest):
    """Real read-only Linux ioctl and block-byte checks, no device setup."""
    _readonly(block_fd)
    _readonly(image_fd)
    st, source = os.fstat(block_fd), os.fstat(image_fd)
    if (not stat.S_ISBLK(st.st_mode) or os.major(st.st_rdev) != 7 or
            not stat.S_ISREG(source.st_mode) or source.st_size != size or
            fcntl.fcntl(image_fd, fcntl.F_GET_SEALS) & _SEALS != _SEALS):
        _deny('Sealed source and loop block FD required')
    if _read_ioctl(block_fd, BLKSSZGET, '=i') != 512:
        _deny('Unexpected loop logical sector size')
    first = _loop_status(block_fd)
    verify_loop_record(first, source.st_dev, source.st_ino, size,
                       _read_ioctl(block_fd, BLKGETSIZE64, '=Q'), _read_ioctl(block_fd, BLKROGET, '=i'))
    if _hash_exact(block_fd,size) != digest:
        _deny('Loop block bytes differ from approved image')
    last = _loop_status(block_fd)
    verify_loop_record(last, source.st_dev, source.st_ino, size,
                       _read_ioctl(block_fd, BLKGETSIZE64, '=Q'), _read_ioctl(block_fd, BLKROGET, '=i'))
    if (first != last or os.fstat(block_fd).st_rdev != st.st_rdev or
            _read_ioctl(block_fd, BLKSSZGET, '=i') != 512):
        _deny('Loop mapping changed during inspection')
    return (os.major(st.st_rdev), os.minor(st.st_rdev)), first


def verify_vfs_flags(flags):
    required = os.ST_RDONLY | os.ST_NOSUID | os.ST_NODEV | os.ST_NOEXEC
    if flags & required != required:
        _deny('VFS flags incomplete')


def verify_visible_tree(root_fd, tree, *, owner):
    """Independent complete tree scan, no external paths or writes.

    This checks the normalized manifest; mount identity/flags are checked by
    inspect_mounts separately. ROMFS presents the privileged VM's UID 0.
    """
    _readonly(root_fd)
    if type(tree) is not SealedTree or type(owner) is not int or owner < 0:
        _deny('Expected sealed tree required')
    with capture_tree(root_fd, owner, expected=tree.digest) as actual:
        if actual.manifest != tree.manifest:
            _deny('Visible mount tree differs')
    return tree.digest


def verify_cleanup_records(records, receipts):
    """Evidence of absence from this namespace, not of global loop detach."""
    for receipt in receipts:
        for r in records.values():
            if (r.mount_id == receipt.mount_id or r.device == receipt.device or
                    r.target == receipt.target or r.target.startswith(receipt.target+'/')):
                _deny('Mount cleanup incomplete')


@dataclass(frozen=True, slots=True)
class MountReceipt:
    target: str
    mount_id: int
    device: tuple[int,int]
    image_sha256: str
    tree_manifest: str


def _dup(stack, fd):
    if type(fd) is not int or fd < 0:
        _deny('Invalid descriptor')
    copy = os.dup(fd)
    stack.callback(os.close, copy)
    return copy


def inspect_mounts(origin_namespace_fd, specifications, image_fds, block_fds, root_fds, trees):
    """Observe three separately prepared VM mounts; close all private FD copies.

    The current namespace must be distinct from a pinned origin and completely
    private. All supplied FDs are borrowed, not closed. A trusted VM owner must
    prevent other processes changing mount/loop state. No mount, lease or launch.
    """
    if platform.system() != 'Linux' or platform.machine() not in ('x86_64','aarch64') or struct.calcsize('P') != 8:
        _deny('Unsupported kernel inspection ABI')
    groups = (specifications, image_fds, block_fds, root_fds, trees)
    if any(type(g) is not tuple or len(g) != 3 for g in groups):
        _deny('Three exact image roles required')
    try:
        with ExitStack() as stack:
            origin = _dup(stack, origin_namespace_fd)
            ns = os.open('/proc/thread-self/ns/mnt', os.O_RDONLY | os.O_CLOEXEC)
            stack.callback(os.close, ns)
            baseline, current = namespace_id(origin), namespace_id(ns)
            records = _mountinfo()
            verify_namespace(baseline, current, records)
            receipts = []
            observed = []
            used_devices = set()
            for spec, i, b, r, tree in zip(*groups):
                i,b,r = (_dup(stack,x) for x in (i,b,r))
                target, digest, size, manifest = spec
                if tree.digest != manifest:
                    _deny('Inspection manifest mismatch')
                verify_image_fd(i,tree,digest,size)
                device, mapping = verify_loop_fd(b,i,size,digest)
                root = os.fstat(r)
                identity = mount_id(r)
                if (device in used_devices or not stat.S_ISDIR(root.st_mode) or
                        (os.major(root.st_dev), os.minor(root.st_dev)) != device or
                        os.readlink(f'/proc/thread-self/fd/{r}') != target):
                    _deny('Mounted root FD mismatch')
                verify_mount_record(records,identity,target,device)
                verify_vfs_flags(os.fstatvfs(r).f_flag)
                verify_visible_tree(r,tree,owner=0)
                if mount_id(r) != identity or _loop_status(b) != mapping:
                    _deny('Mount or loop identity changed')
                used_devices.add(device)
                receipts.append(MountReceipt(target,identity,device,digest,manifest))
                observed.append((r,b,identity,mapping,device))
            # Recheck every role after the last scan, not only after its own scan.
            for r,b,identity,mapping,device in observed:
                if (mount_id(r)!=identity or _loop_status(b)!=mapping or
                        (os.major(os.fstat(b).st_rdev),os.minor(os.fstat(b).st_rdev))!=device):
                    _deny('Final mount or loop identity changed')
                verify_vfs_flags(os.fstatvfs(r).f_flag)
            with open('/proc/thread-self/ns/mnt','rb') as after:
                if namespace_id(after.fileno()) != current or _mountinfo() != records:
                    _deny('Namespace or mount table changed')
            return current,tuple(receipts)
    except (OSError, ValueError, TypeError, AttributeError, struct.error):
        raise IsolationError('Mount inspection unavailable') from None


def verify_namespace_cleanup(namespace_fd, receipts):
    """Read-only cleanup check while still in the same private namespace."""
    try:
        with open('/proc/thread-self/ns/mnt','rb') as ns:
            if namespace_id(namespace_fd) != namespace_id(ns.fileno()):
                _deny('Wrong cleanup namespace')
            records = _mountinfo()
            if any(r.optional for r in records.values()):
                _deny('Cleanup namespace no longer private')
            verify_cleanup_records(records,receipts)
    except OSError:
        raise IsolationError('Cleanup observation unavailable') from None


def verify_loop_detached(fd, device):
    """Independent post-cleanup observation; caller reopens the original device.

    ENXIO from LOOP_GET_STATUS64 is the only accepted detached evidence. No
    ioctl mutates the device, and a missing device is not claimed as success.
    """
    try:
        _readonly(fd)
        st=os.fstat(fd)
        if not stat.S_ISBLK(st.st_mode) or (os.major(st.st_rdev),os.minor(st.st_rdev))!=device or device[0]!=7:
            _deny('Wrong cleanup block device')
        try:
            _loop_status(fd)
        except OSError as exc:
            if exc.errno == errno.ENXIO:
                return
            raise
        _deny('Loop device still attached')
    except OSError:
        raise IsolationError('Loop cleanup observation unavailable') from None
