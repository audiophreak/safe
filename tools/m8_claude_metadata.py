#!/usr/bin/env python3
"""M8 Stage A: establish, from Claude Code's own session records, how each manual request was answered.

The owner answers SAFE's exported requests in their own Claude Code session (Stage A). Claude Code keeps a local
record of every session under ``~/.claude/projects/<escaped working directory>/*.jsonl``. This module reads
**only** the records whose ``cwd`` is the Stage A work directory, and from them **only** these metadata fields:

* ``version`` (Claude Code version), ``timestamp``, ``isSidechain``, ``cwd``;
* for model turns: ``message.model``, ``effort``, ``message.stop_reason`` and the refusal category in
  ``message.stop_details``;
* for tool calls: the tool name and its ``file_path`` (to see which ``request-NNN.md`` was read and which
  ``response-NNN.json`` was written);
* for file attachments (``@request-NNN.md``, Claude Code 2.1.33x): the attachment type and ``filename`` only;
* whether a session file was derived from an earlier one (``derived-from``: a ``/clear`` or a resume);
* for the owner's slash commands: the command name only (``/clear``, ``/model``, ``/effort``).

It never reads message text, prompts, tool results or file contents from the records, never reads Claude Code
settings or credential stores, and changes nothing. SAFE's engine does not use this module; it is evaluation
tooling that replaces hand-copied operator declarations with recorded facts. Facts it cannot establish (how the
owner is signed in, and that the owner chose the model) stay the owner's attestation.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

PROJECTS = Path.home() / ".claude" / "projects"
COMMAND = re.compile(r"<command-name>\s*(/[a-z-]+)\s*</command-name>")
FRESH_COMMANDS = frozenset({"/clear"})  # a new session is fresh too


def project_dir(work: Path, projects: Path = PROJECTS) -> Path:
    """Claude Code's record directory for a working directory (every non-alphanumeric character becomes '-')."""
    return projects / re.sub(r"[^A-Za-z0-9]", "-", str(work))


@dataclass
class Attempt:
    n: int
    session: str
    started: str
    fresh_context: bool
    models: set[str] = field(default_factory=set)
    efforts: set[str] = field(default_factory=set)
    sidechain_models: set[str] = field(default_factory=set)
    refusal: str | None = None
    written_at: str | None = None
    version: str | None = None


def _ts(s: str) -> float:
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def _user_command(rec: dict[str, Any]) -> str | None:
    msg = rec.get("message")
    if not isinstance(msg, dict):
        return None
    content = msg.get("content")
    if isinstance(content, str):
        m = COMMAND.search(content[:400])  # the command tag only; nothing else of the text is used
        return m.group(1) if m else None
    return None


def _start(attempts: list[Attempt], seen: set[int], n: int, session: str, ts: str, version: str | None) -> Attempt:
    """A new answer attempt; fresh when no other request has been in this conversation since the last /clear."""
    fresh = not (seen - {n}) and n not in seen
    att = Attempt(n, session, ts, fresh, version=version)
    attempts.append(att)
    seen.add(n)
    return att


def observe(work: Path, projects: Path = PROJECTS) -> dict[str, Any]:
    """Return what the session records establish per request number (see the module docstring)."""
    work = work.resolve()
    req_re = re.compile(r"^request-(\d{3})\.md$")
    resp_re = re.compile(r"^response-(\d{3})\.json$")
    pdir = project_dir(work, projects)
    attempts: list[Attempt] = []
    versions: set[str] = set()
    sessions: list[str] = []
    files = sorted(pdir.glob("*.jsonl")) if pdir.is_dir() else []
    for f in files:
        records = []
        with f.open(encoding="utf-8", errors="replace") as fh:
            for line in fh:
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(rec, dict) and rec.get("cwd") == str(work) and isinstance(rec.get("timestamp"), str):
                    records.append(rec)
        if not records:
            continue
        records.sort(key=lambda r: _ts(r["timestamp"]))
        sessions.append(f.stem)
        # A new session file starts with an empty conversation, unless it was derived from an earlier session
        # (resume or fork). Claude Code 2.1.33x also writes a derived file for /clear, and the /clear record that
        # follows makes it fresh again.
        derived = any(r.get("type") == "derived-from" for r in records)
        seen_since_fresh: set[int] = {-1} if derived else set()
        cur: Attempt | None = None
        version: str | None = None

        for rec in records:
            if isinstance(rec.get("version"), str):
                versions.add(rec["version"][:32])
                version = rec["version"][:32]
            if rec.get("type") == "attachment":
                att = rec.get("attachment") if isinstance(rec.get("attachment"), dict) else {}
                fn = att.get("filename") if att.get("type") == "file" else None
                if isinstance(fn, str) and Path(fn).parent == work and (m := req_re.match(Path(fn).name)):
                    cur = _start(attempts, seen_since_fresh, int(m.group(1)), f.stem, rec["timestamp"], version)
                continue
            if rec.get("type") == "user":
                cmd = _user_command(rec)
                if cmd in FRESH_COMMANDS:
                    seen_since_fresh.clear()
                    cur = None
                continue
            if rec.get("type") != "assistant" or not isinstance(rec.get("message"), dict):
                continue
            msg = rec["message"]
            if rec.get("isSidechain"):
                if cur is not None and isinstance(msg.get("model"), str):
                    cur.sidechain_models.add(msg["model"])
                continue
            for c in msg.get("content") or []:
                if not (isinstance(c, dict) and c.get("type") == "tool_use"):
                    continue
                fp = (c.get("input") or {}).get("file_path")
                if not isinstance(fp, str) or Path(fp).parent != work:
                    continue
                name = Path(fp).name
                if c.get("name") == "Read" and (m := req_re.match(name)):
                    n = int(m.group(1))
                    if cur is None or cur.n != n or cur.written_at:  # an attached request read again is one attempt
                        cur = _start(attempts, seen_since_fresh, n, f.stem, rec["timestamp"], version)
                elif (
                    c.get("name") in ("Write", "Edit")
                    and (m := resp_re.match(name))
                    and cur is not None
                    and int(m.group(1)) == cur.n
                ):
                    cur.written_at = rec["timestamp"]
            if cur is not None:
                if isinstance(msg.get("model"), str):
                    cur.models.add(msg["model"])
                if isinstance(rec.get("effort"), str):
                    cur.efforts.add(rec["effort"])
                if msg.get("stop_reason") == "refusal":
                    det = msg.get("stop_details") if isinstance(msg.get("stop_details"), dict) else {}
                    cat = str(det.get("category") or "unspecified")
                    cur.refusal = cat if re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", cat) else "unspecified"
    per: dict[int, dict[str, Any]] = {}
    for n in sorted({a.n for a in attempts}):
        mine = [a for a in attempts if a.n == n]
        resp = work / f"response-{n:03d}.json"
        written = [a for a in mine if a.written_at]
        final = written[-1] if written else mine[-1]
        file_matches = None
        if resp.is_file() and final.written_at:
            # the file on disk was last written by this attempt (not edited by hand afterwards)
            file_matches = abs(resp.stat().st_mtime - _ts(final.written_at)) <= 5
        per[n] = {
            "attempts": len(mine),
            "session": final.session,
            "started": final.started,
            "models": sorted(final.models),
            "efforts": sorted(final.efforts),
            "sidechain_models": sorted(final.sidechain_models),
            "fresh_context": final.fresh_context,
            "claude_code_version": final.version,
            "refusal": final.refusal if not final.written_at else None,
            "response_written_at": final.written_at,
            "response_file_matches_session": file_matches,
            "earlier_attempts": [
                {"started": a.started, "efforts": sorted(a.efforts), "refusal": a.refusal, "wrote": bool(a.written_at)}
                for a in mine
                if a is not final
            ],
        }
    return {
        "source": "Claude Code session records for the work directory (metadata fields only; see tools/"
        "m8_claude_metadata.py)",
        "observed_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "record_directory_present": pdir.is_dir(),
        "sessions": sessions,
        "claude_code_versions": sorted(versions),
        "requests": {f"{n:03d}": v for n, v in per.items()},
    }
