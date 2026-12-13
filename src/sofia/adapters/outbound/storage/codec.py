"""Versioned canonical JSON for trusted domain snapshots; never pickle or import types dynamically."""
from dataclasses import fields
from datetime import datetime
from enum import Enum
import json
from uuid import UUID
from sofia.domain import (Project, Task, Action, Plan, PathPayload, ProfilePayload, Artifact,
    ExecutionResult, ExecutionIntent, MemoryEntry, Policy, Approval, ProjectId, TaskId,
    ActionId, ActorId, ApprovalId, PolicyVersion, RelativePath, Digest, Budget,
    ResourceLimits, ActionKind, Outcome, TaskState, KnowledgeClass)
from sofia.application.dto import Scope, AuditEvent
from sofia.application.security.gateway import SecurityEvent, SecurityEventKind, Operation
from sofia.application.errors import PersistenceError

_TYPES = {c.__name__: c for c in (Project, Task, Action, Plan, PathPayload, ProfilePayload,
    Artifact, ExecutionResult, ExecutionIntent, MemoryEntry, Policy, Approval, ProjectId,
    TaskId, ActionId, ActorId, ApprovalId, PolicyVersion, RelativePath, Digest, Budget,
    ResourceLimits, ActionKind, Outcome, TaskState, KnowledgeClass, Scope, AuditEvent,
    SecurityEvent, SecurityEventKind, Operation)}
MAX_BYTES = 4 * 1024 * 1024

def _json(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False)

def _pack(value):
    cls = type(value)
    if cls in _TYPES.values():
        data = value.value if isinstance(value, Enum) else {f.name: _pack(getattr(value, f.name)) for f in fields(value)}
        return {'type': cls.__name__, 'data': data}
    if cls is UUID: return {'type':'uuid','data':str(value)}
    if cls is datetime: return {'type':'datetime','data':value.isoformat()}
    if cls is tuple: return {'type':'tuple','data':[_pack(x) for x in value]}
    if cls is frozenset: return {'type':'set','data':sorted((_pack(x) for x in value), key=_json)}
    if value is None or cls in (str,int,bool): return value
    raise ValueError('Unsupported record')

def _unpack(value):
    if value is None or type(value) in (str,int,bool): return value
    if type(value) is not dict or set(value) != {'type','data'}: raise ValueError('Invalid record')
    tag, data = value['type'], value['data']
    if tag == 'uuid': return UUID(data)
    if tag == 'datetime': return datetime.fromisoformat(data)
    if tag in ('tuple','set'):
        if type(data) is not list: raise ValueError('Invalid sequence')
        return (tuple if tag == 'tuple' else frozenset)(_unpack(x) for x in data)
    cls = _TYPES[tag]
    if issubclass(cls, Enum): return cls(data)
    if type(data) is not dict or set(data) != {f.name for f in fields(cls)}: raise ValueError('Invalid fields')
    return cls(**{k:_unpack(v) for k,v in data.items()})

def encode(value):
    try:
        raw = _json({'version':1,'record':_pack(value)})
        if len(raw) > MAX_BYTES: raise ValueError('Record too large')
        return raw
    except Exception:
        raise PersistenceError('Record encoding rejected') from None

def decode(raw, expected):
    try:
        if type(raw) is not str or len(raw) > MAX_BYTES: raise ValueError('Invalid record size')
        obj = json.loads(raw)
        if type(obj) is not dict or set(obj) != {'version','record'} or type(obj['version']) is not int or obj['version'] != 1: raise ValueError('Unsupported codec')
        result = _unpack(obj['record'])
        if type(result) is not expected or encode(result) != raw: raise ValueError('Noncanonical record')
        return result
    except Exception:
        raise PersistenceError('Stored record invalid') from None
