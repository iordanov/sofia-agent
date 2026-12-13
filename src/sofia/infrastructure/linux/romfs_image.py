"""Deterministic, strictly limited Linux ROMFS candidate builder.

No subprocess, mount, loop device, live lease or execution authority. The
separate parser verifies the entire generated filesystem against a SealedTree.
"""
from dataclasses import dataclass
import fcntl
import hashlib
import os
import struct
from threading import RLock

from .filesystem import IsolationError
from .sealed_tree import SealedTree, _NOEXEC, _SEALS, _write_all, MAX_TOTAL, MAX_ENTRIES

MAGIC = b'-rom1fs-'
VOLUME = b'sofia-offline\0\0\0'
MAX_IMAGE = MAX_TOTAL + MAX_ENTRIES * 512 + 4096
_FACTORY = object()


def _aligned(n, block=16):
    return (n + block - 1) // block * block


def _checksum(data):
    return (-sum(x[0] for x in struct.iter_unpack('>I', data))) & 0xffffffff


def _name(value):
    raw = value.encode('ascii') + b'\0'
    return raw.ljust(_aligned(len(raw)), b'\0')


@dataclass
class _Node:
    name: str
    kind: int
    path: str = ''
    size: int = 0
    next: object = None
    target: object = None
    offset: int = 0

    @property
    def length(self):
        return 16 + len(_name(self.name)) + _aligned(self.size)


def _layout(tree):
    if tree.root_mode != 0o555:
        raise IsolationError('ROMFS requires normalized directory mode 0555')
    entries = tree.entries
    groups = {'': []}
    for e in entries:
        if len(e.path.rsplit('/',1)[-1]) > 127:
            raise IsolationError('ROMFS name limit exceeded')
        if e.size is None:
            if e.mode != 0o555:
                raise IsolationError('Unsupported ROMFS directory mode')
            groups[e.path] = []
        elif e.mode not in (0o444, 0o555):
            raise IsolationError('Unsupported ROMFS file mode')
    for e in entries:
        parent = e.path.rpartition('/')[0]
        if parent not in groups:
            raise IsolationError('Missing parent')
        groups[parent].append(e)
    root = _Node('.', 9)
    nodes = []
    def directory(node, parent, path):
        dot = node if not path else _Node('.', 0, target=node)
        up = _Node('..', 0, target=parent)
        siblings = [dot, up]
        for e in sorted(groups[path], key=lambda x: x.path):
            kind = 9 if e.size is None else 10 if e.mode == 0o555 else 2
            siblings.append(_Node(e.path.rsplit('/', 1)[-1], kind, e.path, e.size or 0))
        node.target = dot
        for a,b in zip(siblings, siblings[1:]):
            a.next = b
        for item in siblings:
            nodes.append(item)
            if item is not dot and item.kind == 9:
                directory(item, node, item.path)
    directory(root, root, '')
    offset = 32
    for node in nodes:
        node.offset = offset
        offset += node.length
    if _aligned(offset,1024) > MAX_IMAGE:
        raise IsolationError('ROMFS image quota exceeded')
    return nodes, offset


class SealedImage:
    """An owned non-executable sealed file descriptor, never a mount capability."""
    def __init__(self, fd, descriptor, *, _factory=None):
        if _factory is not _FACTORY:
            raise IsolationError('Use verified image builder')
        self._fd, self._record = fd, descriptor.copy()
        self._lock = RLock()

    def verify(self, tree):
        from .romfs_verify import verify_romfs
        with self._lock:
            if self._fd is None:
                raise IsolationError('Image closed')
            result = verify_romfs(self._fd, tree, self._record['sha256'])
            if result != self._record:
                raise IsolationError('Image descriptor changed')
            return result

    def duplicate_verified(self, tree, approved_digest):
        """Pin exact bytes; caller owns a read-only FD. No live-mount permission."""
        with self._lock:
            if self.verify(tree)['sha256'] != approved_digest:
                raise IsolationError('Image digest not approved')
            fd = os.open(f'/proc/self/fd/{self._fd}', os.O_RDONLY | os.O_CLOEXEC)
            try:
                a,b = os.fstat(fd),os.fstat(self._fd)
                if (a.st_dev,a.st_ino)!=(b.st_dev,b.st_ino) or fcntl.fcntl(fd,fcntl.F_GET_SEALS)&_SEALS!=_SEALS:
                    raise IsolationError('Image descriptor exchange')
                return fd
            except BaseException:
                os.close(fd)
                raise

    def close(self):
        with self._lock:
            if self._fd is not None:
                fd,self._fd=self._fd,None
                os.close(fd)

    def __enter__(self):
        if self._fd is None:
            raise IsolationError('Image closed')
        return self

    def __exit__(self,*exc):
        self.close()


def build_romfs(tree):
    """Create actual ROMFS-format bytes, seal, then independently read them back."""
    if type(tree) is not SealedTree:
        raise IsolationError('Sealed tree required')
    from .romfs_verify import verify_romfs
    nodes,size = _layout(tree)
    fd = None
    try:
        fd = os.memfd_create('sofia-romfs-offline',os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING|_NOEXEC)
        _write_all(fd,MAGIC+struct.pack('>II',size,0)+VOLUME)
        for node in nodes:
            meta = struct.pack('>IIII',(node.next.offset if node.next else 0)|node.kind,
                               node.target.offset if node.target else 0,node.size,0)+_name(node.name)
            meta=meta[:12]+struct.pack('>I',_checksum(meta))+meta[16:]
            _write_all(fd,meta)
            if node.kind in (2,10):
                data=tree.read(node.path)
                _write_all(fd,data)
                _write_all(fd,b'\0'*(_aligned(len(data))-len(data)))
        _write_all(fd,b'\0'*(_aligned(size,1024)-size))
        checksum=struct.pack('>I',_checksum(os.pread(fd,min(size,512),0)))
        if os.pwrite(fd,checksum,12)!=4:
            raise IsolationError('Incomplete ROMFS superblock')
        fcntl.fcntl(fd,fcntl.F_ADD_SEALS,_SEALS)
        # Builder computes full byte hash; verifier independently recomputes it.
        h=hashlib.sha256()
        for offset in range(0,_aligned(size,1024),65536):
            h.update(os.pread(fd,65536,offset))
        record=verify_romfs(fd,tree,h.hexdigest())
        result=SealedImage(fd,record,_factory=_FACTORY)
        fd=None
        return result
    except (OSError,AttributeError,struct.error):
        raise IsolationError('ROMFS image creation failed') from None
    finally:
        if fd is not None:
            os.close(fd)
