"""Conservative egress filter. Exact allowlisting and human review remain mandatory."""
import re
from sofia.domain.errors import AccessDenied

_SECRET_PATTERNS = tuple(re.compile(p, re.IGNORECASE | re.MULTILINE) for p in (
    r'-----BEGIN [^-\r\n]{0,80}(?:PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----',
    r'\b(?:sk-(?:proj-)?[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9_]{12,}|github_pat_[A-Za-z0-9_]{12,})\b',
    r'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b',
    r'\b(?:authorization\s*[:=]\s*)?bearer\s+\S+',
    r'\b(?:password|passwd|passphrase|api[_-]?key|access[_-]?token|secret(?:[_-]?key)?|client[_-]?secret)\s*["\']?\s*[:=]\s*\S+',
    r'\b[a-z][a-z0-9+.-]*://[^\s/@:]+:[^\s/@]+@',
))


def require_safe_context(context: bytes, max_bytes: int = 65536) -> None:
    """Reject suspected secrets or non-text; never silently alter approved bytes."""
    if type(context) is not bytes or not 0 < len(context) <= max_bytes:
        raise AccessDenied('Context blocked by egress policy')
    try:
        decoded = context.decode('utf-8', errors='strict')
    except UnicodeError:
        raise AccessDenied('Context blocked by egress policy') from None
    if any(not c.isprintable() and c not in '\n\r\t' for c in decoded):
        raise AccessDenied('Context blocked by egress policy')
    if any(pattern.search(decoded) for pattern in _SECRET_PATTERNS):
        raise AccessDenied('Context blocked by egress policy')
