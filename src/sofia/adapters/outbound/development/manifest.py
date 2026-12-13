"""Bounded, canonical virtual workspace formats. Never interpret source as code."""
from base64 import b64encode, b64decode
import json
from sofia.domain import Digest, RelativePath
from sofia.application.security.rules import safe_path
from sofia.application.errors import PersistenceError

MAX_FILE = 1024 * 1024
MAX_TOTAL = 4 * MAX_FILE
MAX_FILES = 256
ABSENT = Digest.canonical({'absent': True})


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True,
                      allow_nan=False).encode('ascii')


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate key')
        result[key] = value
    return result


def unpack(raw, limit):
    if type(raw) is not bytes or not 0 < len(raw) <= limit:
        raise PersistenceError('Invalid development record size')
    try:
        obj = json.loads(raw.decode('ascii'), object_pairs_hook=_pairs)
        if canonical(obj) != raw:
            raise ValueError('Noncanonical record')
        return obj
    except (ValueError, TypeError, RecursionError, UnicodeError):
        raise PersistenceError('Invalid development record') from None


def valid_path(path):
    return type(path) is RelativePath and safe_path(path) and len(path.value) <= 512


def _path(value):
    try:
        p = RelativePath(value)
        if not valid_path(p):
            raise ValueError('Disallowed path')
        return p
    except Exception:
        raise PersistenceError('Unsafe virtual path') from None


def _bytes(data):
    if type(data) is not bytes or len(data) > MAX_FILE:
        raise PersistenceError('Invalid virtual file size')
    return b64encode(data).decode('ascii')


def _decode(value):
    try:
        if type(value) is not str or len(value) > 1400000:
            raise ValueError('Invalid base64')
        data = b64decode(value, validate=True)
        if _bytes(data) != value:
            raise ValueError('Noncanonical base64')
        return data
    except (ValueError, TypeError):
        raise PersistenceError('Invalid virtual file encoding') from None


def encode_snapshot(files):
    if type(files) is not dict or len(files) > MAX_FILES:
        raise PersistenceError('Workspace file limit exceeded')
    names = set()
    encoded = {}
    total = 0
    for path, data in files.items():
        name = _path(path).value
        folded = name.casefold()
        if folded in names:
            raise PersistenceError('Ambiguous virtual path')
        names.add(folded)
        encoded[name] = _bytes(data)
        total += len(data)
    if total > MAX_TOTAL or any(any('/'.join(p.split('/')[:i]) in names
            for i in range(1, len(p.split('/')))) for p in names):
        raise PersistenceError('Workspace capacity or path collision')
    return canonical({'version': 1, 'files': encoded})


def decode_snapshot(raw):
    obj = unpack(raw, 6000000)
    if type(obj) is not dict or set(obj) != {'version','files'} or type(obj['version']) is not int or obj['version'] != 1 or type(obj['files']) is not dict:
        raise PersistenceError('Invalid snapshot schema')
    if len(obj['files']) > MAX_FILES:
        raise PersistenceError('Workspace file limit exceeded')
    files = {path: _decode(data) for path, data in obj['files'].items()}
    if encode_snapshot(files) != raw:
        raise PersistenceError('Snapshot mismatch')
    return files


def encode_patch(base, path, replacement):
    if type(base) is not Digest or not valid_path(path):
        raise PersistenceError('Invalid patch binding')
    return canonical({'version': 1, 'base': base.value, 'path': path.value,
                      'replacement': _bytes(replacement)})


def decode_patch(raw):
    obj = unpack(raw, 1500000)
    if type(obj) is not dict or set(obj) != {'version','base','path','replacement'} or type(obj['version']) is not int or obj['version'] != 1:
        raise PersistenceError('Invalid patch schema')
    try:
        result = Digest(obj['base']), _path(obj['path']), _decode(obj['replacement'])
    except Exception:
        raise PersistenceError('Invalid patch record') from None
    if encode_patch(*result) != raw:
        raise PersistenceError('Patch mismatch')
    return result


def changes(before, after):
    """Git-oriented diff manifest; not an executable patch or an actual Git commit."""
    return [{'path': p, 'before': Digest.of(before[p]).value if p in before else None,
             'after': Digest.of(after[p]).value if p in after else None}
            for p in sorted(before.keys() | after.keys()) if before.get(p) != after.get(p)]
