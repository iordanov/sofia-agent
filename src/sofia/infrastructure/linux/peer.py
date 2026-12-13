"""Kernel credentials from an accepted AF_UNIX stream; never from JSON."""
import socket
import struct
from dataclasses import dataclass
from .filesystem import IsolationError


@dataclass(frozen=True, slots=True)
class PeerCredentials:
    pid: int
    uid: int
    gid: int


def peer_credentials(connection):
    if (type(connection) is not socket.socket or connection.family != socket.AF_UNIX or
            connection.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM or
            connection.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)):
        raise IsolationError('Connected Unix stream required')
    try:
        connection.getpeername()
        raw = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i'))
        pid, uid, gid = struct.unpack('3i', raw)
    except (OSError, struct.error):
        raise IsolationError('Peer credentials unavailable') from None
    if pid <= 0 or uid < 0 or gid < 0:
        raise IsolationError('Invalid peer credentials')
    return PeerCredentials(pid, uid, gid)


from contextlib import contextmanager
import os
import re
import stat
from pathlib import Path


@contextmanager
def unix_listener(path: Path, group: int, mode=0o660):
    """Bind only inside a preprovisioned, non-client-writable directory.

    Linux /proc/self/fd pins the directory during bind. No automatic unlink of
    existing paths, no network listener, no request protocol or server loop.
    Caller must provision protected ancestor directories and verify peer identity.
    """
    if (os.geteuid() == 0 or os.getuid() != os.geteuid() or not isinstance(path, Path) or not path.is_absolute() or
            '..' in path.parts or not re.fullmatch(r'[A-Za-z0-9_-][A-Za-z0-9_.-]{0,63}',path.name) or
            type(group) is not int or group <= 0 or mode not in (0o600,0o660)):
        raise IsolationError('Invalid Unix listener configuration')
    fd=os.open(path.parent, os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC|os.O_NOFOLLOW)
    server=None
    identity=None
    try:
        directory=os.fstat(fd)
        if (directory.st_uid != os.geteuid() or directory.st_mode & 0o022 or
                directory.st_mode & 0o007 or (mode==0o660 and (directory.st_gid!=group or not directory.st_mode&0o010))):
            raise IsolationError('Unsafe socket directory permissions')
        server=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        # bind() fails if there is ANY existing directory entry at this name.
        server.bind(f'/proc/self/fd/{fd}/{path.name}')
        created=os.stat(path.name,dir_fd=fd,follow_symlinks=False)
        identity=(created.st_dev,created.st_ino)
        if not stat.S_ISSOCK(created.st_mode) or created.st_uid!=os.geteuid() or created.st_gid!=group:
            raise IsolationError('Unexpected socket ownership')
        os.chmod(path.name,mode,dir_fd=fd)
        current=os.stat(path.name,dir_fd=fd,follow_symlinks=False)
        if (current.st_dev,current.st_ino)!=identity or stat.S_IMODE(current.st_mode)!=mode:
            raise IsolationError('Socket permissions unconfirmed')
        server.listen(8)
        yield server
    finally:
        if server is not None:
            server.close()
        try:
            if identity is not None:
                current=os.stat(path.name,dir_fd=fd,follow_symlinks=False)
                if (current.st_dev,current.st_ino)==identity and stat.S_ISSOCK(current.st_mode):
                    os.unlink(path.name,dir_fd=fd)
        except FileNotFoundError:
            pass
        finally:
            os.close(fd)
