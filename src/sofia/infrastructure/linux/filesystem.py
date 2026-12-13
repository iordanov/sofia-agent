"""Read-only descriptor-relative file access; no unsafe fallback for openat2."""
import ctypes
import os
import platform
import stat
import hashlib
from threading import RLock


class IsolationError(RuntimeError):
    """Redacted technical failure; no host paths in the message."""


class _How(ctypes.Structure):
    _fields_ = [('flags', ctypes.c_uint64), ('mode', ctypes.c_uint64), ('resolve', ctypes.c_uint64)]


def _open_beneath(root_fd, path):
    if platform.system() != 'Linux' or platform.machine() not in ('x86_64', 'aarch64'):
        raise IsolationError('openat2 architecture unsupported')
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    # NO_XDEV | NO_MAGICLINKS | NO_SYMLINKS | BENEATH
    how = _How(os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW, 0, 0x0f)
    fd = libc.syscall(ctypes.c_long(437), ctypes.c_int(root_fd), ctypes.c_char_p(os.fsencode(path)),
                      ctypes.byref(how), ctypes.c_size_t(ctypes.sizeof(how)))
    if fd < 0:
        raise IsolationError('Secure open refused')
    return fd


class ReadOnlyRoot:
    """Registered root FD; admin must protect its ancestors and prevent concurrent writers.

    File descriptor pinning prevents pathname substitution after open. Reject hardlinks,
    special files, symlinks and mount crossings. No write/delete API in this milestone.
    """
    def __init__(self, path):
        if not os.path.isabs(path):
            raise IsolationError('Absolute registered root required')
        self._lock = RLock()
        self._fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)

    def close(self):
        with self._lock:
            if self._fd is not None:
                os.close(self._fd)
                self._fd = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def read(self, path, max_bytes, expected=None):
        if (type(path) is not str or len(path) > 4096 or
                any(p in ('', '.', '..') for p in path.split('/')) or '\x00' in path or
                type(max_bytes) is not int or not 1 <= max_bytes <= 16 * 1024 * 1024):
            raise IsolationError('Invalid read contract')
        with self._lock:
            if self._fd is None:
                raise IsolationError('Registered root closed')
            fd = _open_beneath(self._fd, path)
        try:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > max_bytes:
                raise IsolationError('File type or size denied')
            # O_PATH inspects type without opening devices/FIFOs for I/O.
            read_fd = os.open(f'/proc/self/fd/{fd}', os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
            try:
                current = os.fstat(read_fd)
                if (current.st_dev, current.st_ino) != (before.st_dev, before.st_ino):
                    raise IsolationError('File identity changed')
                return self._read_fd(read_fd, before, max_bytes, expected)
            finally:
                os.close(read_fd)
        finally:
            os.close(fd)

    @staticmethod
    def _read_fd(fd, before, max_bytes, expected):
        data = bytearray()
        while len(data) <= max_bytes:
            chunk = os.read(fd, min(65536, max_bytes + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        after = os.fstat(fd)
        if (len(data) > max_bytes or after.st_nlink != 1 or
            (before.st_size, before.st_mtime_ns, before.st_ctime_ns) !=
            (after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
            raise IsolationError('File changed or exceeded limit')
        result = bytes(data)
        if expected is not None and hashlib.sha256(result).hexdigest() != expected:
            raise IsolationError('File digest mismatch')
        return result
