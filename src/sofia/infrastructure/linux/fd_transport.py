"""One-packet Unix FD transport; no paths, commands or privileged operations.

Both endpoints must enable SO_PASSCRED before the first peer message. The
connected peer identity and kernel per-message credentials must agree.
"""
import array
import os
import socket
import struct
import time
from .filesystem import IsolationError

MAX_PACKET = 4096
FD_COUNT = 3
_INT = array.array('i').itemsize
# Linux UAPI SCM_PIDFD=4; kernels with SO_PASSPIDFD may attach a pidfd.
_SCM_PIDFD = getattr(socket, "SCM_PIDFD", 4)
_CRED = struct.Struct('=iII')
_ANC = socket.CMSG_SPACE(FD_COUNT * _INT) + socket.CMSG_SPACE(_CRED.size)


def prepare_socket(sock):
    if (type(sock) is not socket.socket or sock.family != socket.AF_UNIX or
            sock.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_SEQPACKET):
        raise IsolationError('Unix sequenced packet socket required')
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    sock.set_inheritable(False)


def authenticate(sock, peer_uid):
    if (type(peer_uid) is not int or not 0 < peer_uid < 2**32-1 or
            os.getuid() != os.geteuid() or os.geteuid() == 0 or peer_uid == os.geteuid()):
        raise IsolationError('Separate non-root identities required')
    prepare_socket(sock)
    sock.getpeername()
    cred = _CRED.unpack(sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _CRED.size))
    if cred[0] <= 0 or cred[1] != peer_uid or cred[2] == 2**32-1:
        raise IsolationError('Unexpected connected peer')
    return cred


def remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError('Handoff deadline expired')
    return seconds


def send_packet(sock, raw, fds, deadline):
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_PACKET or type(fds) is not tuple or len(fds) not in (0, FD_COUNT):
        raise IsolationError('Invalid packet')
    if any(type(fd) is not int or fd < 0 for fd in fds):
        raise IsolationError('Invalid descriptor')
    ancillary = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', fds))] if fds else []
    sock.settimeout(remaining(deadline))
    if sock.sendmsg([raw], ancillary) != len(raw):
        raise IsolationError('Incomplete packet')


def close_fds(fds):
    """Attempt every close once; never retry a potentially reused FD number."""
    failed = False
    for fd in fds:
        try:
            os.close(fd)
        except OSError:
            failed = True
    if failed:
        raise IsolationError('Descriptor cleanup unconfirmed')


def receive_packet(sock, cred, count, deadline):
    """Return owned descriptors only after validating the entire ancillary envelope."""
    if count not in (0, FD_COUNT):
        raise IsolationError('Invalid expected count')
    sock.settimeout(remaining(deadline))
    raw, ancillary, flags, _ = sock.recvmsg(MAX_PACKET, _ANC, socket.MSG_CMSG_CLOEXEC)
    fds = []
    credentials = []
    invalid = False
    rights_messages = 0
    try:
        # Collect EVERY delivered FD before evaluating flags/credentials or JSON.
        for level, kind, value in ancillary:
            if level == socket.SOL_SOCKET and kind in (socket.SCM_RIGHTS, _SCM_PIDFD):
                rights_messages += kind == socket.SCM_RIGHTS
                invalid |= kind != socket.SCM_RIGHTS
                numbers = array.array('i')
                numbers.frombytes(value[:len(value)//_INT*_INT])
                fds.extend(numbers)
                invalid |= len(value) % _INT != 0
            elif level == socket.SOL_SOCKET and kind == socket.SCM_CREDENTIALS and len(value) == _CRED.size:
                credentials.append(_CRED.unpack(value))
            else:
                invalid = True
        if not raw and not ancillary and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
            raise EOFError('Peer disconnected')
        if (invalid or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or
                rights_messages != bool(count) or len(fds) != count or
                any(os.get_inheritable(fd) for fd in fds)):
            raise IsolationError('Invalid ancillary packet')
        if not raw or credentials != [cred]:
            raise IsolationError('Message credentials mismatch')
        result = tuple(fds)
        fds.clear()
        return raw, result
    finally:
        close_fds(fds)
