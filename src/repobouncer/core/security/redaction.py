"""Redaction helpers: sensitive values must never reach reports or logs in full."""
from __future__ import annotations

import re

_MIN_LEN_FOR_PARTIAL = 16
_BLOCK_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
]
_KV_PATTERN = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key)\b(\s*[:=]\s*)(['\"]?)([^\s'\",;]+)\3"
)


def redact_secret(value: str) -> str:
    """Mask a secret; reveal at most 2 chars at each end, and only for long values."""
    if not value:
        return ""
    if len(value) < _MIN_LEN_FOR_PARTIAL:
        return "*" * 8
    return f"{value[:2]}{'*' * 8}{value[-2:]}"


def redact_text(text: str) -> str:
    """Best-effort scrub of well-known secret shapes from free text (logs, snippets)."""

    def _block(m: re.Match[str]) -> str:
        s = m.group(0)
        return redact_secret(s) if len(s) < 80 else "[REDACTED]"

    def _kv(m: re.Match[str]) -> str:
        return f"{m.group(1)}{m.group(2)}{m.group(3)}{redact_secret(m.group(4))}{m.group(3)}"

    out = text
    for pat in _BLOCK_PATTERNS:
        out = pat.sub(_block, out)
    return _KV_PATTERN.sub(_kv, out)
