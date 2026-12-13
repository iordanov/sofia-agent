"""Immutable values; no filesystem access, clocks, randomness or I/O."""
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import json
import re
from uuid import UUID
from .errors import InvariantViolation, BudgetExceeded


def require(condition: bool, message: str) -> None:
    if not condition:
        raise InvariantViolation(message)


def uint(value: int, name: str, minimum: int = 0) -> None:
    require(type(value) is int and value >= minimum, f"Invalid {name}")


def utc(value: datetime) -> datetime:
    require(isinstance(value, datetime) and value.utcoffset() is not None, "Aware time required")
    return value.astimezone(timezone.utc)


@dataclass(frozen=True, slots=True)
class Identifier:
    value: UUID

    def __post_init__(self):
        require(isinstance(self.value, UUID) and self.value.int != 0, "Nonzero UUID required")

    def __str__(self):
        return str(self.value)


class ProjectId(Identifier):
    __slots__ = ()


class TaskId(Identifier):
    __slots__ = ()


class ActionId(Identifier):
    __slots__ = ()


class ApprovalId(Identifier):
    __slots__ = ()


class ActorId(Identifier):
    __slots__ = ()


@dataclass(frozen=True, slots=True)
class PolicyVersion:
    value: int

    def __post_init__(self):
        uint(self.value, "policy version", 1)


@dataclass(frozen=True, slots=True)
class RelativePath:
    value: str

    def __post_init__(self):
        v = self.value
        require(isinstance(v, str) and bool(v) and len(v) <= 4096, "Invalid path")
        require(not any(ord(c) < 32 or ord(c) == 127 for c in v) and "\\" not in v and ":" not in v, "Invalid path characters")
        require(all(p not in ("", ".", "..", ".git") for p in v.split("/")), "Unsafe relative path")


@dataclass(frozen=True, slots=True)
class Digest:
    value: str

    def __post_init__(self):
        require(isinstance(self.value, str) and re.fullmatch(r"[0-9a-f]{64}", self.value) is not None, "SHA-256 hex required")

    @classmethod
    def of(cls, data: bytes):
        return cls(sha256(data).hexdigest())

    @classmethod
    def canonical(cls, value):
        return cls.of(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii"))


@dataclass(frozen=True, slots=True)
class ResourceLimits:
    timeout_seconds: int
    memory_mib: int
    cpu_percent: int
    output_bytes: int = 1_048_576
    max_processes: int = 64
    disk_bytes: int = 1_073_741_824

    def __post_init__(self):
        for name in ("timeout_seconds", "memory_mib", "cpu_percent", "output_bytes", "max_processes", "disk_bytes"):
            uint(getattr(self, name), name, 1)


@dataclass(frozen=True, slots=True)
class Budget:
    """Integer micro-USD; reservations pessimistic, unknown usage blocks calls."""
    limit: int
    spent: int = 0
    reserved: int = 0
    uncertain: bool = False

    def __post_init__(self):
        for name in ("limit", "spent", "reserved"):
            uint(getattr(self, name), name)
        require(type(self.uncertain) is bool, "Invalid uncertainty")

    def reserve(self, amount: int):
        uint(amount, "reservation", 1)
        if self.uncertain or self.spent + self.reserved + amount > self.limit:
            raise BudgetExceeded("Budget unavailable")
        return Budget(self.limit, self.spent, self.reserved + amount)

    def settle(self, reservation: int, actual: int):
        uint(reservation, "reservation", 1)
        uint(actual, "actual usage")
        require(reservation <= self.reserved, "Reservation not available")
        return Budget(self.limit, self.spent + actual, self.reserved - reservation, self.uncertain)

    def mark_unknown(self):
        return Budget(self.limit, self.spent, self.reserved, True)
