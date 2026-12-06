"""Sensitive-data redaction for events, logs, API errors and CLI output.

Redaction is applied *before* data is persisted to the event log or shown to a user. It is a
defence-in-depth control: SAFE avoids handling secrets in the first place (it never reads
credential stores), but target content, tool output and error messages may contain them.
"""

from __future__ import annotations

import os
import re
from typing import Any

REDACTED = "[REDACTED]"
MAX_STRING = 4000
MAX_DEPTH = 8
MAX_ITEMS = 200

# Token prefixes minted by SAFE itself (launch, session, CSRF, CLI tokens).
SAFE_TOKEN = re.compile(r"\bsafe[lsxc]_[A-Za-z0-9_\-]{16,}")

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    SAFE_TOKEN,
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----[\s\S]*?(?:-----END[^-]*-----|$)"),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b"),
    re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}"),
    re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9]{32,}"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
    re.compile(r"\bpypi-[A-Za-z0-9_\-]{50,}"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/\-]{8,}=*"),
    re.compile(r"(?i)(?<=[?&#])(?:t|token|access_token|key|api_key|session)=[^&\s#]+"),
    re.compile(
        r"(?i)\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\b(\s*[:=]\s*)"
        r"['\"]?[^\s'\"]{6,}['\"]?"
    ),
)

SENSITIVE_KEYS = re.compile(
    r"(?i)(password|passwd|secret|token|api[_-]?key|authorization|cookie|credential|private[_-]?key|csrf)"
)

#: SAFE's own configuration fields whose names contain a sensitive word but whose values are not
#: secrets (an amount, the *name* of an environment variable). Their values still go through
#: pattern-based redaction.
NON_SECRET_KEYS = frozenset({"metered_authorization_usd", "api_key_env"})


def _home_patterns() -> list[tuple[re.Pattern[str], str]]:
    pats: list[tuple[re.Pattern[str], str]] = []
    home = os.path.expanduser("~")
    if home and home not in ("/", "~"):
        pats.append((re.compile(re.escape(home) + r"(?=/|\b|$)"), "~"))
    # Any other user's home directory is replaced by a placeholder. Only a path that *starts* with /Users or /home
    # is a home directory; a later path component named ``home`` is not (M11 G-26: the tools directory was shown
    # mangled).
    pats.append((re.compile(r"(?:(?<![^\s\"'`=:,;(\[{<>|])|(?<=file://))/Users/[A-Za-z0-9._-]+"), "/Users/<user>"))
    pats.append((re.compile(r"(?:(?<![^\s\"'`=:,;(\[{<>|])|(?<=file://))/home/[A-Za-z0-9._-]+"), "/home/<user>"))
    return pats


_HOME = _home_patterns()


def redact_text(text: str, *, max_len: int = MAX_STRING) -> str:
    out = text
    for pat in SECRET_PATTERNS:
        out = pat.sub(REDACTED, out)
    for pat, repl in _HOME:
        out = pat.sub(repl, out)
    if len(out) > max_len:
        out = out[:max_len] + f"…[truncated {len(out) - max_len} chars]"
    return out


def redact(value: Any, *, _depth: int = 0) -> Any:
    """Recursively redact a JSON-like value. Keys that look sensitive have their values removed."""
    if _depth > MAX_DEPTH:
        return "[depth limit]"
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for i, (k, v) in enumerate(value.items()):
            if i >= MAX_ITEMS:
                out["…"] = f"[{len(value) - MAX_ITEMS} more keys]"
                break
            key = str(k)
            if (
                SENSITIVE_KEYS.search(key)
                and key not in NON_SECRET_KEYS
                and not isinstance(v, bool | int | float | type(None))
            ):
                out[key] = REDACTED
            else:
                out[key] = redact(v, _depth=_depth + 1)
        return out
    if isinstance(value, list | tuple):
        items = [redact(v, _depth=_depth + 1) for v in list(value)[:MAX_ITEMS]]
        if len(value) > MAX_ITEMS:
            items.append(f"[{len(value) - MAX_ITEMS} more items]")
        return items
    if isinstance(value, bool | int | float) or value is None:
        return value
    return redact_text(str(value))
