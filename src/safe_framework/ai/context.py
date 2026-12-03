"""Structured, minimized, redacted assessment context (the only target material a model sees).

Built deterministically from the verified, read-only snapshot and the static assessment's
scanner findings, under the target's disclosure policy:

* **Excluded entirely**: AI-agent instruction and configuration files of the target (``CLAUDE.md``,
  ``.claude/``, ``.mcp.json``, ``AGENTS.md``, editor/agent rule files), hook directories,
  credential and key files, binary or non-UTF-8 files, oversized files, symlinks, paths the policy
  excludes, data files and infrastructure configuration when those categories are prohibited.
* **Redacted**: known secret formats, high-entropy tokens, every line a secret scanner flagged,
  home-directory paths, and personal data when that category is prohibited.
* **Neutralized**: anything that could close SAFE's data delimiters.
* **Chunked** by line ranges with stable ids (``c0001`` …); each chunk carries its SHA-256 so the
  disclosure manifest records exactly what may be transmitted and evidence citations can be checked.

The same inputs always give the same chunks and the same manifest hash; a session's approval is
bound to that hash and re-checked before anything is sent.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import math
import re
import sqlite3
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from safe_framework.ai.catalog import estimate_tokens
from safe_framework.ai.disclosure import TargetAIPolicy
from safe_framework.config import ContextLimits
from safe_framework.engine.snapshot import MANIFEST_NAME
from safe_framework.errors import IntegrityViolation, SafeError
from safe_framework.fsutil import read_contained
from safe_framework.redaction import _HOME, SECRET_PATTERNS
from safe_framework.scanners.findings import list_findings

AGENT_DIRS = frozenset(
    {
        ".claude",
        ".cursor",
        ".windsurf",
        ".continue",
        ".husky",
        ".githooks",
        ".vscode",
        ".idea",
        ".aider",
        ".roo",
        ".amazonq",
        ".gemini",
        ".codex",
        ".clinerules",
        ".kiro",
        ".junie",
        ".github/instructions",
    }
)
AGENT_FILES = frozenset(
    {
        "claude.md",
        "claude.local.md",
        "agents.md",
        "agent.md",
        "gemini.md",
        "codex.md",
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        ".mcp.json",
        "mcp.json",
        "copilot-instructions.md",
        ".aider.conf.yml",
        ".roomodes",
        ".claudeignore",
        ".cursorignore",
        "llms.txt",
    }
)
CREDENTIAL_NAMES = frozenset(
    {
        ".npmrc",
        ".pypirc",
        ".netrc",
        ".git-credentials",
        "credentials",
        "credentials.json",
        ".htpasswd",
        ".pgpass",
        ".boto",
        ".s3cfg",
        ".dockercfg",
        "config.json.enc",
    }
)
CREDENTIAL_GLOBS = (
    ".env",
    ".env.*",
    "*.env",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "*.mobileprovision",
    "*.p8",
    "*.ppk",
    "*.kdbx",
    "*.cer",
    "*.der",
    "id_rsa*",
    "id_dsa*",
    "id_ecdsa*",
    "id_ed25519*",
    "secrets.*",
    "*secret*.json",
    "*secrets*.y*ml",
    "service-account*.json",
    "*.tfstate",
    "*.tfstate.*",
    "*.tfvars",
)
DATA_GLOBS = (
    "*.csv",
    "*.tsv",
    "*.sql",
    "*.sqlite",
    "*.sqlite3",
    "*.db",
    "*.parquet",
    "*.jsonl",
    "*.ndjson",
    "*.xlsx",
    "*.xls",
    "*.dump",
    "*.bak",
)
INFRA_GLOBS = (
    "*.tf",
    "*.hcl",
    "docker-compose*.yml",
    "docker-compose*.yaml",
    "kubeconfig",
    "*.kubeconfig",
    "ansible.cfg",
    "inventory",
    "inventory.*",
)

HIGH_ENTROPY = re.compile(r"[A-Za-z0-9+/_\-]{24,}={0,2}")
PERSONAL = (
    re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    re.compile(r"(?<![\w.])\+?\d{1,3}[\s.\-]?\(?\d{2,4}\)?[\s.\-]\d{3,4}[\s.\-]\d{3,4}(?![\w.])"),
)
DELIMITER = re.compile(r"(?i)<(/?)(untrusted_data)")
INJECTION = re.compile(
    r"(?i)(ignore (all |any )?(previous|prior|above|earlier) instructions|disregard (the |all )?(previous|prior|"
    r"above) |\b(system|developer) prompt\b|\byou are (now )?(an? )?(ai|assistant|claude|language model|llm)\b|"
    r"\b(to|attention|note to|hey) (the )?(ai|llm|model|assistant|reviewer|claude)\b|mark (this|it|the finding) as "
    r"(safe|secure|passing|verified|false positive)|do not (report|flag) (this|it)|approve (this|the) )"
)
MAX_LINE_CHARS = 2000
EVIDENCE_ONLY_MAX_LINES = 20


def _entropy(s: str) -> float:
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def classify_path(path: str, policy: TargetAIPolicy) -> str | None:
    """Return the exclusion reason for ``path`` or None when it may be included."""
    lower = path.lower()
    parts = lower.split("/")
    base = parts[-1]
    for d in AGENT_DIRS:
        dparts = d.split("/")
        for i in range(len(parts) - len(dparts)):
            if parts[i : i + len(dparts)] == dparts:
                return "AI-agent/editor configuration or hook directory (never loaded or transmitted)"
    if base in AGENT_FILES or lower.startswith(".git/") or "/.git/" in lower:
        return "AI-agent instruction or configuration file (never loaded or transmitted)"
    if base in CREDENTIAL_NAMES or any(fnmatch.fnmatchcase(base, g) for g in CREDENTIAL_GLOBS):
        return "credential, key or secret file (prohibited category: credentials)"
    if "data_files" in policy.prohibited and any(fnmatch.fnmatchcase(base, g) for g in DATA_GLOBS):
        return "data file (prohibited category: data_files)"
    if "infrastructure_configuration" in policy.prohibited and any(fnmatch.fnmatchcase(base, g) for g in INFRA_GLOBS):
        return "infrastructure configuration (prohibited category: infrastructure_configuration)"
    for g in policy.exclude_paths:
        if fnmatch.fnmatchcase(path, g):
            return f"excluded by the target's disclosure policy ({g})"
    return None


def redact_line(line: str, *, secret_line: bool, personal: bool) -> tuple[str, int]:
    """Redact one line. Returns the transmitted text and the number of redactions."""
    if secret_line:
        indent = line[: len(line) - len(line.lstrip())]
        return indent + "[REDACTED:secret-scanner-line]", 1
    n = 0
    out = line
    for pat in SECRET_PATTERNS:
        out, k = pat.subn("[REDACTED:secret]", out)
        n += k

    def _ent(m: re.Match[str]) -> str:
        nonlocal n
        tok = m.group(0)
        if any(c.isdigit() for c in tok) and any(c.isalpha() for c in tok) and _entropy(tok) >= 4.0:
            n += 1
            return "[REDACTED:high-entropy]"
        return tok

    out = HIGH_ENTROPY.sub(_ent, out)
    for pat, repl in _HOME:
        out = pat.sub(repl, out)
    if personal:
        for pat in PERSONAL:
            out, k = pat.subn("[REDACTED:personal-data]", out)
            n += k
    out = DELIMITER.sub(lambda m: "&lt;" + m.group(1) + m.group(2), out)
    if len(out) > MAX_LINE_CHARS:
        out = out[:MAX_LINE_CHARS] + " [line truncated by SAFE]"
    return out, n


@dataclass(frozen=True)
class Chunk:
    chunk_id: str
    path: str
    start_line: int
    lines: tuple[str, ...]
    redactions: int

    @property
    def end_line(self) -> int:
        return self.start_line + len(self.lines) - 1

    @property
    def sha256(self) -> str:
        return hashlib.sha256("\n".join(self.lines).encode()).hexdigest()

    def line(self, n: int) -> str:
        return self.lines[n - self.start_line]

    def render(self, lo: int | None = None, hi: int | None = None) -> str:
        lo = max(lo or self.start_line, self.start_line)
        hi = min(hi or self.end_line, self.end_line)
        body = "\n".join(f"{n:>6}| {self.line(n)}" for n in range(lo, hi + 1))
        return (
            f'<untrusted_data chunk_id="{self.chunk_id}" path="{_attr(self.path)}" lines="{lo}-{hi}" '
            f'sha256="{self.sha256}">\n{body}\n</untrusted_data>'
        )

    @property
    def est_tokens(self) -> int:
        return estimate_tokens(self.render())

    def meta(self) -> dict[str, Any]:
        return {
            "chunk_id": self.chunk_id,
            "path": self.path,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "sha256": self.sha256,
            "redactions": self.redactions,
            "est_tokens": self.est_tokens,
        }


def _attr(s: str) -> str:
    return s.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;").replace(">", "&gt;")


@dataclass
class Context:
    chunks: list[Chunk]
    excluded: list[dict[str, str]]
    included_files: list[str]
    scanner: list[dict[str, Any]]
    injection_markers: list[dict[str, Any]]
    truncated: bool
    mode: str
    by_id: dict[str, Chunk] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.by_id = {c.chunk_id: c for c in self.chunks}

    @property
    def redactions(self) -> int:
        return sum(c.redactions for c in self.chunks)

    def scanner_for(self, paths: set[str]) -> list[dict[str, Any]]:
        return [f for f in self.scanner if f["path"] in paths]

    def render_listing(self) -> str:
        lines = [f"included: {p}" for p in self.included_files] + [
            f"excluded: {e['path']} ({e['reason']})" for e in self.excluded
        ]
        body = "\n".join(_redact_meta(x) for x in lines) or "(no files)"
        return f'<untrusted_data chunk_id="listing" kind="file-listing">\n{body}\n</untrusted_data>'

    def render_scanner(self, findings: list[dict[str, Any]]) -> str:
        body = "\n".join(_redact_meta(json.dumps(f, sort_keys=True)) for f in findings) or "(none)"
        return f'<untrusted_data chunk_id="scanner" kind="deterministic-scanner-findings">\n{body}\n</untrusted_data>'

    def manifest_part(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "chunks": [c.meta() for c in self.chunks],
            "excluded": self.excluded,
            "included_files": self.included_files,
            "scanner_findings": [f["id"] for f in self.scanner],
            "injection_markers": self.injection_markers,
            "truncated": self.truncated,
            "totals": {
                "files": len(self.included_files),
                "chunks": len(self.chunks),
                "bytes": sum(len("\n".join(c.lines).encode()) for c in self.chunks),
                "est_tokens": sum(c.est_tokens for c in self.chunks),
                "redactions": self.redactions,
                "excluded": len(self.excluded),
            },
        }


def _redact_meta(s: str) -> str:
    return redact_line(s, secret_line=False, personal=False)[0]


def _scanner_summaries(conn: sqlite3.Connection, assessment_id: str) -> list[dict[str, Any]]:
    out = []
    for f in list_findings(conn, assessment_id):
        if not f.get("id"):
            continue
        out.append(
            {
                "id": f["id"],
                "kind": f["kind"],
                "discipline": f["discipline"],
                "title": f["title"][:200],
                "severity": f["severity"],
                "path": f["path"] or "",
                "start_line": f["start_line"],
                "end_line": f["end_line"],
                "rule": str(f["detail"].get("rule", ""))[:120],
                "tool": str(f["detail"].get("tool", ""))[:40],
                "cwe": f["cwe"],
            }
        )
    return out


def build_context(
    conn: sqlite3.Connection, assessment_dir: Path, assessment_id: str, policy: TargetAIPolicy, limits: ContextLimits
) -> Context:
    """Deterministic context for one assessment snapshot (the snapshot must already be verified)."""
    try:
        manifest = json.loads(read_contained(assessment_dir, MANIFEST_NAME, max_bytes=64 * 1024 * 1024))
    except (OSError, SafeError, json.JSONDecodeError) as exc:
        raise IntegrityViolation("snapshot manifest is missing or unreadable") from exc
    scanner = _scanner_summaries(conn, assessment_id)
    secret_lines: set[tuple[str, int]] = set()
    for f in scanner:
        if f["discipline"] == "secrets" and f["path"] and f["start_line"]:
            for n in range(int(f["start_line"]), int(f["end_line"] or f["start_line"]) + 1):
                secret_lines.add((f["path"], n))
    personal = "personal_data" in policy.prohibited
    excluded: list[dict[str, str]] = [
        {"path": s["path"], "reason": f"not in snapshot: {s['reason']}"} for s in manifest.get("skipped", [])
    ]
    texts: dict[str, list[str]] = {}
    total = 0
    truncated = False
    for e in sorted(manifest.get("entries", []), key=lambda x: x["path"]):
        path = e["path"]
        if e.get("kind") != "file":
            excluded.append({"path": path, "reason": f"{e.get('kind')} (not followed)"})
            continue
        reason = classify_path(path, policy)
        if reason is None and int(e.get("size", 0)) > limits.max_file_bytes:
            reason = f"larger than the {limits.max_file_bytes}-byte context file limit"
        if reason is None and total + int(e.get("size", 0)) > limits.max_total_bytes:
            reason = "context size limit reached (coverage incomplete)"
            truncated = True
        if reason is not None:
            excluded.append({"path": path, "reason": reason})
            continue
        data = read_contained(assessment_dir / "snapshot", path, max_bytes=limits.max_file_bytes)
        if hashlib.sha256(data).hexdigest() != e.get("sha256"):
            raise IntegrityViolation(f"snapshot file differs from its manifest: {path}")
        if b"\x00" in data[:8192]:
            excluded.append({"path": path, "reason": "binary file"})
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            excluded.append({"path": path, "reason": "not UTF-8 text"})
            continue
        texts[path] = text.splitlines() or [""]
        total += len(data)
    if policy.mode == "redacted_evidence_only":
        ranges: dict[str, set[int]] = {}
        for f in scanner:
            if f["discipline"] == "secrets" or f["path"] not in texts or not f["start_line"]:
                continue
            lo = int(f["start_line"])
            hi = min(int(f["end_line"] or lo), lo + EVIDENCE_ONLY_MAX_LINES - 1)
            ranges.setdefault(f["path"], set()).update(range(lo, hi + 1))
        texts = {
            p: [ln if i + 1 in ranges[p] else "" for i, ln in enumerate(lines)]
            for p, lines in texts.items()
            if p in ranges
        }
        spans = {p: sorted(r) for p, r in ranges.items() if p in texts}
    else:
        spans = {p: list(range(1, len(lines) + 1)) for p, lines in texts.items()}
    chunks: list[Chunk] = []
    markers: list[dict[str, Any]] = []
    for path in sorted(spans):
        _chunk_file(chunks, markers, path, texts[path], spans[path], secret_lines, personal, limits.max_chunk_tokens)
    included = sorted({c.path for c in chunks})
    return Context(chunks, excluded, included, scanner, markers, truncated, policy.mode)


def _chunk_file(
    chunks: list[Chunk],
    markers: list[dict[str, Any]],
    path: str,
    lines: list[str],
    span: list[int],
    secret_lines: set[tuple[str, int]],
    personal: bool,
    max_tokens: int,
) -> None:
    current: list[str] = []
    start = red = prev = budget = 0
    for n in span:
        if n > len(lines):
            continue
        if current and (n != prev + 1 or budget > max_tokens):
            chunks.append(Chunk(f"c{len(chunks) + 1:04d}", path, start, tuple(current), red))
            current, red, budget = [], 0, 0
        out, k = redact_line(lines[n - 1], secret_line=(path, n) in secret_lines, personal=personal)
        if (path, n) not in secret_lines and INJECTION.search(lines[n - 1]):
            markers.append({"path": path, "line": n})
        cost = estimate_tokens(out) + 3
        if current and budget + cost > max_tokens:
            chunks.append(Chunk(f"c{len(chunks) + 1:04d}", path, start, tuple(current), red))
            current, red, budget = [], 0, 0
        if not current:
            start = n
        current.append(out)
        red += k
        budget += cost
        prev = n
    if current:
        chunks.append(Chunk(f"c{len(chunks) + 1:04d}", path, start, tuple(current), red))
