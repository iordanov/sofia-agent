"""Bounded one-request Unix stream protocol; no pickle, shell or dynamic routes."""
import json
import re
import socket
import struct
import time
from uuid import UUID

MAX_FRAME = 128 * 1024
TIMEOUT = 3.0
MAX_DEPTH = 32
MAX_NODES = 32768


class ProtocolError(ValueError):
    pass


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ProtocolError('Duplicate field')
        result[key] = value
    return result


def _constant(value):
    raise ProtocolError('Nonfinite number')


def _wire_integer(value):
    # Independent of the interpreter's configurable integer digit limit.
    if len(value) > 20:
        raise ProtocolError('Integer out of range')
    number = int(value)
    if not -(2**63) <= number < 2**63:
        raise ProtocolError('Integer out of range')
    return number


def _validate_tree(obj):
    """Bound nested inputs and require Unicode scalar strings, including keys."""
    pending = [(obj, 0)]
    count = 0
    while pending:
        value, depth = pending.pop()
        count += 1
        if depth > MAX_DEPTH or count > MAX_NODES:
            raise ProtocolError('JSON structure limit exceeded')
        if type(value) is str:
            value.encode('utf-8', errors='strict')
        elif type(value) is dict:
            for key, child in value.items():
                key.encode('utf-8', errors='strict')
                pending.append((child, depth + 1))
        elif type(value) is list:
            pending.extend((child, depth + 1) for child in value)


def decode(raw):
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_FRAME:
        raise ProtocolError('Invalid frame size')
    try:
        obj = json.loads(raw.decode('utf-8'), object_pairs_hook=_pairs, parse_constant=_constant, parse_float=_constant,
                         parse_int=_wire_integer)
        if type(obj) is not dict:
            raise ProtocolError('Object required')
        _validate_tree(obj)
        return obj
    except (ValueError, UnicodeError, RecursionError, OverflowError):
        raise ProtocolError('Invalid JSON object') from None


def fields(obj, required, optional=()):
    if type(obj) is not dict or not set(required) <= obj.keys() or not obj.keys() <= set(required) | set(optional):
        raise ProtocolError('Invalid fields')
    return obj


def integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ProtocolError('Invalid integer')
    return value


def text(value, maximum):
    if type(value) is not str or not 0 < len(value) <= maximum:
        raise ProtocolError('Invalid text')
    return value


def ident(value, cls):
    try:
        result = UUID(text(value, 36))
        if str(result) != value or not result.int:
            raise ValueError()
        return cls(result)
    except (ValueError, TypeError):
        raise ProtocolError('Invalid identity') from None


def nonce(value):
    if type(value) is not str or not re.fullmatch(r'[0-9a-f]{32}', value):
        raise ProtocolError('Invalid nonce')
    return value


def _remaining(deadline):
    remain = deadline - time.monotonic()
    if remain <= 0:
        raise ProtocolError('Frame deadline exceeded')
    return remain


def _read(sock, size, deadline):
    result = bytearray()
    while len(result) < size:
        sock.settimeout(_remaining(deadline))
        chunk = sock.recv(size - len(result))
        if not chunk:
            raise ProtocolError('Truncated frame')
        result.extend(chunk)
    return bytes(result)


def receive(sock, timeout=TIMEOUT):
    deadline = time.monotonic() + timeout
    size = struct.unpack('!I', _read(sock, 4, deadline))[0]
    if not 0 < size <= MAX_FRAME:
        raise ProtocolError('Invalid frame size')
    return decode(_read(sock, size, deadline))


def send(sock, obj, timeout=TIMEOUT):
    raw = json.dumps(obj, ensure_ascii=True, separators=(',', ':'), allow_nan=False).encode('ascii')
    if not 0 < len(raw) <= MAX_FRAME:
        raise ProtocolError('Invalid frame size')
    sock.settimeout(timeout)
    sock.sendall(struct.pack('!I', len(raw)) + raw)


def request(obj):
    fields(obj, ('version', 'nonce', 'operation', 'args'))
    integer(obj['version'], 1, 1)
    nonce(obj['nonce'])
    text(obj['operation'], 40)
    if type(obj['args']) is not dict:
        raise ProtocolError('Invalid arguments')
    return obj


def reply(req, data=None, error=None):
    result = {'version': 1, 'nonce': req['nonce'], 'ok': error is None}
    result['data' if error is None else 'error'] = data if error is None else error
    return result


def check_reply(obj, req):
    fields(obj, ('version', 'nonce', 'ok'), ('data', 'error'))
    integer(obj['version'], 1, 1)
    if nonce(obj['nonce']) != req['nonce'] or type(obj['ok']) is not bool:
        raise ProtocolError('Response binding mismatch')
    if set(obj) != {'version', 'nonce', 'ok', 'data' if obj['ok'] else 'error'}:
        raise ProtocolError('Invalid response')
    if not obj['ok'] and (type(obj['error']) is not str or not re.fullmatch(r'[A-Z_]{1,48}', obj['error'])):
        raise ProtocolError('Invalid response error')
    return obj
