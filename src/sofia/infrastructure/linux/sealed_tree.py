"""Bounded offline tree capture. Sealed bytes, not a mount or execution authority.

The caller supplies an already registered root FD. The source owner and the
provisioner are trusted; untrusted code must never share their identity.
"""
from dataclasses import dataclass
import fcntl
import hashlib
import json
import os
import re
import stat
from threading import RLock

from .filesystem import IsolationError, _open_beneath

MAX_ENTRIES = 4096
MAX_FILE = 64 * 1024 * 1024
MAX_TOTAL = 256 * 1024 * 1024
MAX_DEPTH = 32
_SEGMENT = re.compile(r'[A-Za-z0-9_+-][A-Za-z0-9_+.-]{0,254}\Z', re.ASCII)
# Linux UAPI constants (Python 3.11-3.13 may not expose them).
_NOEXEC = getattr(os, "MFD_NOEXEC_SEAL", 0x0008)
_SEAL_EXEC = getattr(fcntl, "F_SEAL_EXEC", 0x0020)
_FACTORY = object()
_SEALS = (_SEAL_EXEC | fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True,
                      allow_nan=False).encode('ascii')


def _path(path):
    if (type(path) is not str or len(path) > 1024 or len(path.split('/')) > MAX_DEPTH or
            not all(_SEGMENT.fullmatch(x) for x in path.split('/'))):
        raise IsolationError('Unsafe tree path')
    return path


def _write_all(fd, data):
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        if n <= 0:
            raise IsolationError('Incomplete staging write')
        view = view[n:]


def _stamp(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid,
            st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _mode(st, owner, directory):
    if (st.st_uid != owner or st.st_mode & 0o7022 or
            not (stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode)) or
            not st.st_mode & 0o400 or (directory and not st.st_mode & 0o100) or
            (not directory and st.st_nlink != 1)):
        raise IsolationError('Untrusted tree entry')
    return st.st_mode & 0o555


def _no_xattrs(fd):
    # Reject ACLs, file capabilities, and all other extended metadata; no silent stripping.
    if os.listxattr(fd):
        raise IsolationError('Extended metadata denied')


@dataclass(frozen=True, slots=True)
class Entry:
    path: str
    mode: int
    size: int | None = None
    sha256: str | None = None
    offset: int | None = None

    def record(self):
        return {'path': self.path, 'mode': self.mode, 'type': 'dir'} if self.size is None else {
            'path': self.path, 'mode': self.mode, 'type': 'file', 'size': self.size,
            'sha256': self.sha256, 'offset': self.offset}


class SealedTree:
    """Owned, sealed anonymous payload and canonical complete inventory.

    Construct only using capture_tree/seal_snapshot_files. Closing invalidates use.
    Python objects are internal trusted-code handles, not untrusted credentials.
    """
    def __init__(self, fd, entries, root_mode, *, _factory=None):
        if _factory is not _FACTORY:
            raise IsolationError("Use sealed tree capture")
        self._lock = RLock()
        self._fd = fd
        self._entries = tuple(entries)
        self._root_mode = root_mode
        self._manifest = _canonical({'version': 1, 'root_mode': root_mode,
                                     'entries': [e.record() for e in entries]})

    @property
    def manifest(self):
        self._check()
        return self._manifest

    @property
    def digest(self):
        return hashlib.sha256(self.manifest).hexdigest()

    @property
    def entries(self):
        self._check()
        return self._entries

    @property
    def root_mode(self):
        self._check()
        return self._root_mode

    def _check(self):
        with self._lock:
            if self._fd is None or fcntl.fcntl(self._fd, fcntl.F_GET_SEALS) & _SEALS != _SEALS:
                raise IsolationError('Sealed payload unavailable')

    def entry(self, path):
        self._check()
        return next((e for e in self._entries if e.path == path), None)

    def read(self, path):
        with self._lock:
            return self._read(path)

    def _read(self, path):
        entry = self.entry(_path(path))
        if entry is None or entry.size is None:
            raise IsolationError('File absent from inventory')
        data = bytearray()
        while len(data) < entry.size:
            part = os.pread(self._fd, min(65536, entry.size - len(data)), entry.offset + len(data))
            if not part:
                raise IsolationError('Truncated sealed payload')
            data.extend(part)
        if hashlib.sha256(data).hexdigest() != entry.sha256:
            raise IsolationError('Sealed payload mismatch')
        return bytes(data)

    def close(self):
        with self._lock:
            if self._fd is not None:
                fd, self._fd = self._fd, None
                os.close(fd)

    def __enter__(self):
        self._check()
        return self

    def __exit__(self, *exc):
        self.close()


def _sealed(builder):
    fd = None
    try:
        fd = os.memfd_create('sofia-offline-tree', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING | _NOEXEC)
        entries, root_mode = builder(fd)
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, _SEALS)
        result = SealedTree(fd, entries, root_mode, _factory=_FACTORY)
        result._check()
        fd = None
        return result
    except (OSError, AttributeError):
        raise IsolationError('Sealed tree unavailable') from None
    finally:
        if fd is not None:
            os.close(fd)


def capture_tree(root_fd, owner, *, expected=None):
    """Capture every directory and regular file, including empty directories.

    NO_XDEV/NO_SYMLINKS/BENEATH for every descent, O_PATH before file IO,
    inode/metadata comparisons and a sealed copy. Expected is a previously
    approved canonical manifest digest; omitting it is inventory preparation only.
    """
    if type(root_fd) is not int or type(owner) is not int or owner < 0:
        raise IsolationError('Invalid registered root')
    if expected is not None and (type(expected) is not str or not re.fullmatch('[0-9a-f]{64}', expected)):
        raise IsolationError('Invalid expected tree digest')

    def build(payload):
        entries = []
        total = 0
        def list_names(directory):
            names = []
            with os.scandir(directory) as scan:
                for item in scan:
                    if len(names) >= MAX_ENTRIES:
                        raise IsolationError("Tree entry limit")
                    names.append(item.name)
            return sorted(names)
        root = os.dup(root_fd)
        def visit(directory, prefix):
            nonlocal total
            before = os.fstat(directory)
            mode = _mode(before, owner, True)
            _no_xattrs(directory)
            if prefix:
                entries.append(Entry(prefix, mode))
            names = list_names(directory)
            if len(names) + len(entries) > MAX_ENTRIES:
                raise IsolationError('Tree entry limit')
            for name in names:
                path = _path(prefix + '/' + name if prefix else name)
                if len(entries) >= MAX_ENTRIES:
                    raise IsolationError('Tree entry limit')
                pin = _open_beneath(directory, name)
                try:
                    st = os.fstat(pin)
                    is_dir = stat.S_ISDIR(st.st_mode)
                    entry_mode = _mode(st, owner, is_dir)
                    # No open of a device or FIFO: type is checked on the O_PATH pin first.
                    fd = os.open(f'/proc/self/fd/{pin}', os.O_RDONLY | os.O_CLOEXEC |
                                 os.O_NONBLOCK | (os.O_DIRECTORY if is_dir else 0))
                    try:
                        if _stamp(os.fstat(fd)) != _stamp(st):
                            raise IsolationError('Tree identity changed')
                        if is_dir:
                            visit(fd, path)
                        else:
                            _no_xattrs(fd)
                            if st.st_size > MAX_FILE or total + st.st_size > MAX_TOTAL:
                                raise IsolationError('Tree byte limit')
                            remaining = st.st_size
                            digest = hashlib.sha256()
                            while remaining:
                                data = os.read(fd, min(65536, remaining))
                                if not data:
                                    raise IsolationError('Tree file truncated')
                                _write_all(payload, data)
                                digest.update(data)
                                remaining -= len(data)
                            if os.read(fd, 1):
                                raise IsolationError('Tree file grew')
                            entries.append(Entry(path, entry_mode, st.st_size, digest.hexdigest(), total))
                            total += st.st_size
                        if _stamp(os.fstat(fd)) != _stamp(st):
                            raise IsolationError('Tree entry changed')
                    finally:
                        os.close(fd)
                finally:
                    os.close(pin)
            if list_names(directory) != names or _stamp(os.fstat(directory)) != _stamp(before):
                raise IsolationError('Tree directory changed')
            return mode
        try:
            mode = visit(root, '')
            return entries, mode
        finally:
            os.close(root)
    result = _sealed(build)
    if expected is not None and result.digest != expected:
        result.close()
        raise IsolationError('Tree manifest mismatch')
    return result


def seal_snapshot_files(files):
    """Internal helper; input paths and bytes are validated again and copied."""
    if type(files) is not dict or len(files) > MAX_ENTRIES:
        raise IsolationError('Invalid snapshot files')
    files = files.copy()
    dirs = set()
    total = 0
    for path, data in files.items():
        _path(path)
        if type(data) is not bytes or len(data) > MAX_FILE:
            raise IsolationError('Invalid snapshot file')
        total += len(data)
        parts = path.split('/')
        dirs.update('/'.join(parts[:i]) for i in range(1, len(parts)))
        if len(dirs) + len(files) > MAX_ENTRIES or total > MAX_TOTAL:
            raise IsolationError('Snapshot tree limit')
    if dirs.intersection(files) or len(dirs) + len(files) > MAX_ENTRIES or total > MAX_TOTAL:
        raise IsolationError('Snapshot tree limit or collision')
    def build(payload):
        offset = 0
        entries = []
        for path in sorted(dirs | files.keys(), key=lambda p: p.split('/')):
            if path in dirs:
                entries.append(Entry(path, 0o555))
            else:
                data = files[path]
                _write_all(payload, data)
                entries.append(Entry(path, 0o444, len(data), hashlib.sha256(data).hexdigest(), offset))
                offset += len(data)
        return entries, 0o555
    return _sealed(build)


def export_tree(tree, parent_fd, name):
    """New offline staging directory only. Never overwrite or execute.

    Parent is private and owned by the provisioner. Output read-only modes are
    not immutable against that UID. Failed exports remain quarantined (0700).
    """
    if (type(tree) is not SealedTree or type(parent_fd) is not int or
            type(name) is not str or not _SEGMENT.fullmatch(name)):
        raise IsolationError('Invalid staging destination')
    tree._check()
    root = None
    try:
        st = os.fstat(parent_fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
            raise IsolationError('Private staging parent required')
        _no_xattrs(parent_fd)
        os.mkdir(name, 0o700, dir_fd=parent_fd)
        pin = _open_beneath(parent_fd, name)
        try:
            root = os.open(f'/proc/self/fd/{pin}', os.O_DIRECTORY | os.O_RDONLY | os.O_CLOEXEC)
            actual = os.fstat(root)
            if _stamp(actual) != _stamp(os.fstat(pin)) or actual.st_uid != os.geteuid() or stat.S_IMODE(actual.st_mode) != 0o700:
                raise IsolationError('Unexpected staging root')
        finally:
            os.close(pin)
        for entry in tree.entries:
            parent, _, base = entry.path.rpartition('/')
            pfd = _open_beneath(root, parent) if parent else os.dup(root)
            try:
                if entry.size is None:
                    os.mkdir(base, 0o700, dir_fd=pfd)
                else:
                    fd = os.open(base, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW |
                                 os.O_CLOEXEC, 0o600, dir_fd=pfd)
                    try:
                        _write_all(fd, tree.read(entry.path))
                        os.fchmod(fd, entry.mode)
                        os.fsync(fd)
                    finally:
                        os.close(fd)
            finally:
                os.close(pfd)
        for entry in reversed(tree.entries):
            if entry.size is None:
                pin = _open_beneath(root, entry.path)
                try:
                    dfd = os.open(f'/proc/self/fd/{pin}', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
                    try:
                        os.fchmod(dfd, entry.mode)
                        os.fsync(dfd)
                    finally:
                        os.close(dfd)
                finally:
                    os.close(pin)
        os.fchmod(root, tree.root_mode)
        os.fsync(root)
        with capture_tree(root, os.geteuid(), expected=tree.digest):
            pass
        os.fsync(parent_fd)
        return tree.digest
    except (OSError, IsolationError):
        if root is not None:
            try:
                os.fchmod(root, 0o700)
            except OSError:
                # Parent remains private; no success or reusable approval is returned.
                pass
        raise IsolationError('Staging export refused or incomplete') from None
    finally:
        if root is not None:
            os.close(root)
