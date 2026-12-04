"""M8 Stage A: the metadata reader establishes model, effort, context and refusals from synthetic Claude Code
session records, and reads nothing else (no message text). Runs only in pytest's temporary directory."""

from __future__ import annotations

import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from m8_claude_metadata import observe, project_dir  # noqa: E402

SECRET_TEXT = "PROMPT-TEXT-MUST-NOT-BE-READ"


def _rec(work: Path, ts: str, kind: str, **kw: object) -> dict[str, object]:
    return {"type": kind, "timestamp": ts, "cwd": str(work), "version": "9.9.9", **kw}


def _assistant(work: Path, ts: str, model: str, effort: str, tools: list[tuple[str, str]], stop: str = "end_turn"):
    content = [{"type": "text", "text": SECRET_TEXT}] + [
        {"type": "tool_use", "name": name, "input": {"file_path": str(work / f), "content": SECRET_TEXT}}
        for name, f in tools
    ]
    msg: dict[str, object] = {"model": model, "stop_reason": stop, "content": content}
    if stop == "refusal":
        msg["stop_details"] = {"type": "refusal", "category": "cyber", "explanation": SECRET_TEXT}
    return _rec(work, ts, "assistant", effort=effort, message=msg)


def _user(work: Path, ts: str, text: str):
    return _rec(work, ts, "user", message={"role": "user", "content": text})


def test_observe_establishes_model_effort_context_and_refusal(tmp_path: Path) -> None:
    work = tmp_path / "work"
    work.mkdir()
    projects = tmp_path / "projects"
    pdir = project_dir(work, projects)
    pdir.mkdir(parents=True)
    recs = [
        _user(work, "2026-01-01T00:00:00Z", "<command-name>/clear</command-name>"),
        _user(work, "2026-01-01T00:00:01Z", SECRET_TEXT + " request-001"),
        _assistant(work, "2026-01-01T00:00:02Z", "claude-fable-5-2", "medium", [("Read", "request-001.md")]),
        _assistant(work, "2026-01-01T00:00:03Z", "claude-fable-5-2", "medium", [("Write", "response-001.json")]),
        # no /clear: request 002 shares the conversation
        _assistant(work, "2026-01-01T00:01:00Z", "claude-fable-5-2", "high", [("Read", "request-002.md")]),
        _assistant(work, "2026-01-01T00:01:05Z", "claude-fable-5-2", "high", [], stop="refusal"),
        _user(work, "2026-01-01T00:02:00Z", "<command-name>/clear</command-name>"),
        _assistant(work, "2026-01-01T00:02:01Z", "claude-opus-5-5", "high", [("Read", "request-003.md")]),
        _assistant(work, "2026-01-01T00:02:02Z", "claude-opus-5-5", "high", [("Write", "response-003.json")]),
        # a record from another directory is ignored
        {**_assistant(work, "2026-01-01T00:03:00Z", "claude-haiku-5-5", "low", []), "cwd": "/elsewhere"},
    ]
    (pdir / "s1.jsonl").write_text("\n".join(json.dumps(r) for r in recs) + "\n{not json\n")
    for n, ts in ((1, "2026-01-01T00:00:03Z"), (3, "2026-01-01T00:02:02Z")):
        f = work / f"response-{n:03d}.json"
        f.write_text("{}")
        t = datetime.fromisoformat(ts.replace("Z", "+00:00")).replace(tzinfo=UTC).timestamp()
        os.utime(f, (t, t))
    o = observe(work, projects)
    assert o["claude_code_versions"] == ["9.9.9"]
    r = o["requests"]
    assert r["001"]["models"] == ["claude-fable-5-2"] and r["001"]["efforts"] == ["medium"]
    assert r["001"]["fresh_context"] is True and r["001"]["response_file_matches_session"] is True
    assert r["002"]["fresh_context"] is False and r["002"]["refusal"] == "cyber"
    assert r["002"]["response_written_at"] is None
    assert r["003"]["models"] == ["claude-opus-5-5"] and r["003"]["fresh_context"] is True
    assert SECRET_TEXT not in json.dumps(o)
    # a response file edited after the session wrote it is detected
    os.utime(work / "response-003.json", (1, 1))
    assert observe(work, projects)["requests"]["003"]["response_file_matches_session"] is False


def test_observe_reads_attachments_and_derived_sessions(tmp_path: Path) -> None:
    """Claude Code 2.1.33x: /clear writes a session derived from the previous one, and @request-NNN.md arrives as a
    file attachment (filename only is read). A derived session is fresh only after /clear."""
    work = tmp_path / "work"
    work.mkdir()
    projects = tmp_path / "projects"
    pdir = project_dir(work, projects)
    pdir.mkdir(parents=True)

    def attach(ts: str, n: int) -> dict[str, object]:
        return _rec(
            work,
            ts,
            "attachment",
            attachment={"type": "file", "filename": str(work / f"request-{n:03d}.md"), "content": SECRET_TEXT},
        )

    cleared = [
        {"type": "derived-from", "sessionId": "x", "cwd": str(work), "timestamp": "2026-01-02T00:00:00Z"},
        _user(work, "2026-01-02T00:00:01Z", "<command-name>/clear</command-name>"),
        attach("2026-01-02T00:00:02Z", 11),
        _assistant(work, "2026-01-02T00:00:03Z", "claude-fable-5-2", "high", [("Write", "response-011.json")]),
    ]
    resumed = [
        {"type": "derived-from", "sessionId": "y", "cwd": str(work), "timestamp": "2026-01-03T00:00:00Z"},
        attach("2026-01-03T00:00:02Z", 12),
        _assistant(work, "2026-01-03T00:00:03Z", "claude-opus-5-5", "high", [("Write", "response-012.json")]),
    ]
    (pdir / "a.jsonl").write_text("\n".join(json.dumps({**r, "version": "2.1.332"}) for r in cleared) + "\n")
    (pdir / "b.jsonl").write_text("\n".join(json.dumps(r) for r in resumed) + "\n")
    o = observe(work, projects)
    r = o["requests"]
    assert r["011"]["fresh_context"] is True and r["011"]["claude_code_version"] == "2.1.332"
    assert r["012"]["fresh_context"] is False and r["012"]["models"] == ["claude-opus-5-5"]
    assert SECRET_TEXT not in json.dumps(o)


def test_observe_without_records_is_empty(tmp_path: Path) -> None:
    o = observe(tmp_path, tmp_path / "none")
    assert o["record_directory_present"] is False and o["requests"] == {}
