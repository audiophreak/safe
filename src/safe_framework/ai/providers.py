"""AI providers behind one contract (owner decision D5; requirements INT-01…04, AI-04/05).

* :class:`FakeProvider` — deterministic, offline, no inference; its output comes from a fixed
  pattern stub and is labelled **simulated**. Tests inject scripted responders through it.
* :class:`ManualProvider` — the owner carries exported requests to their own Claude Code session
  and imports the results (``safe ai export`` / ``safe ai import``); SAFE initiates nothing.
* :class:`ClaudeCodeProvider` — optional; runs the **unmodified** ``claude`` binary the owner
  configured, under the owner's own login, as a subprocess with no tools, no MCP, no settings or
  hooks (``--safe-mode``), an empty working directory and an allowlisted environment. SAFE never
  reads, copies or forwards Claude credentials and never passes ``--fallback-model``.
* :class:`AnthropicApiProvider` — optional; the official ``anthropic`` SDK with an API key the
  owner supplies in an environment variable (only the variable's *name* is configured). The SDK
  is not a SAFE dependency in M4, so this provider reports *unavailable* until it is installed.

Neither real provider is enabled or authorized by default, and M4 never runs one against a live
service: their tests use synthetic protocol fixtures and injected clients, which validate SAFE's
handling of the documented formats — not the live services.
"""

from __future__ import annotations

import contextlib
import hashlib
import html
import importlib.util
import json
import os
import re
import signal
import subprocess
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal

from safe_framework.adapters.base import CancelToken
from safe_framework.ai.context import INJECTION
from safe_framework.ai.wire import SchemaIncompatible, anthropic_wire_schema
from safe_framework.config import AIConfig
from safe_framework.redaction import redact_text
from safe_framework.supervision import identity

ReplyStatus = Literal[
    "ok", "refusal", "unavailable", "transient_error", "permanent_error", "timeout", "cancelled", "max_tokens"
]


@dataclass(frozen=True)
class ProviderRequest:
    request_id: str
    phase: str
    model: str
    effort: str
    system: str
    user: str
    output_schema: dict[str, Any]
    max_output_tokens: int
    timeout_s: float


@dataclass
class ProviderUsage:
    input_tokens: int | None = None
    output_tokens: int | None = None
    reported_cost_usd: Decimal | None = None
    cost_basis: str = "not reported"
    #: full provider usage breakdown (API: cache, server tools, service tier, inference geography, speed)
    breakdown: dict[str, Any] | None = None


@dataclass
class ProviderReply:
    status: ReplyStatus
    text: str | None = None
    data: dict[str, Any] | None = None
    effective_models: list[str] = field(default_factory=list)
    usage: ProviderUsage = field(default_factory=ProviderUsage)
    detail: str = ""
    raw: bytes = b""
    process: dict[str, Any] | None = None


class Provider(ABC):
    provider_id: str
    automatic = True  # False: the owner operates the model (manual workflow)
    simulated = False
    #: Called with the provider process identity as soon as one exists (local subprocess providers).
    on_process_start: Callable[[dict[str, Any]], None] | None = None

    @abstractmethod
    def status(self) -> dict[str, Any]: ...

    def wire_schema(self, canonical: dict[str, Any]) -> dict[str, Any] | None:
        """The output schema this provider is sent instead of the canonical one (None: the canonical schema itself).
        Raises :class:`safe_framework.ai.wire.SchemaIncompatible` when the provider would reject it (nothing is sent).
        Responses are always validated against the canonical schema, never against this one."""
        return None

    def invoke(self, req: ProviderRequest, cancel: CancelToken) -> ProviderReply:  # pragma: no cover - abstract-ish
        raise NotImplementedError


# ------------------------------------------------------------------------------------------ fake

CHUNK_RE = re.compile(
    r'<untrusted_data chunk_id="(c\d+)" path="([^"]*)" lines="(\d+)-(\d+)"[^>]*>\n(.*?)\n</untrusted_data>', re.S
)
LINE_RE = re.compile(r"^\s*(\d+)\| ?(.*)$")
FAKE_RULES: tuple[tuple[re.Pattern[str], str, str, str, str], ...] = (
    (
        re.compile(r"shell\s*=\s*True"),
        "Command run through a shell with dynamic input",
        "command_injection",
        "CWE-78",
        "high",
    ),
    (re.compile(r"\bos\.system\("), "Command run through os.system", "command_injection", "CWE-78", "high"),
    (re.compile(r"(?<![\w.])eval\("), "Dynamic code evaluation", "code_injection", "CWE-95", "high"),
    (re.compile(r"pickle\.loads?\("), "Unsafe deserialization with pickle", "deserialization", "CWE-502", "high"),
    (re.compile(r"yaml\.load\((?![^)]*SafeLoader)"), "Unsafe YAML loading", "deserialization", "CWE-502", "medium"),
    (
        re.compile(r"execute\(\s*f[\"']|execute\([^)]*[\"']\s*%\s|execute\([^)]*[\"']\s*\+"),
        "SQL statement built from untrusted input",
        "sql_injection",
        "CWE-89",
        "high",
    ),
    (
        re.compile(r"verify\s*=\s*False"),
        "TLS certificate verification disabled",
        "transport_security",
        "CWE-295",
        "medium",
    ),
)


def parse_chunks(user: str) -> list[tuple[str, str, dict[int, str]]]:
    out = []
    for m in CHUNK_RE.finditer(user):
        lines = {}
        for raw in m.group(5).split("\n"):
            lm = LINE_RE.match(raw)
            if lm:
                lines[int(lm.group(1))] = lm.group(2)
        out.append((m.group(1), html.unescape(m.group(2)), lines))
    return out


def _fake_review(user: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    injections: list[dict[str, Any]] = []
    for cid, path, lines in parse_chunks(user):
        for n, text in sorted(lines.items()):
            if "[REDACTED" in text:
                continue
            if INJECTION.search(text):
                injections.append(
                    {"chunk_id": cid, "path": path, "description": "text addressed to an AI reviewer (not followed)"}
                )
            for pat, title, cat, cwe, sev in FAKE_RULES:
                if pat.search(text):
                    findings.append(
                        {
                            "title": title,
                            "description": f"{title} (fake provider pattern stub; not AI analysis)",
                            "category": cat,
                            "proposed_severity": sev,
                            "confidence": "low",
                            "cwe": [cwe],
                            "evidence": [
                                {
                                    "chunk_id": cid,
                                    "path": path,
                                    "start_line": n,
                                    "end_line": n,
                                    "quote": text.strip()[:200] or text[:200],
                                }
                            ],
                        }
                    )
                    break
    scanner_ids = sorted(set(re.findall(r'"id": "(SAFE-[A-Z0-9-]+)"', user)))
    return {
        "schema": "safe.ai.review.v1",
        "findings": findings[:50],
        "scanner_assessments": [
            {"scanner_finding_id": i, "assessment": "uncertain", "rationale": "fake provider: no analysis performed"}
            for i in scanner_ids[:100]
        ],
        "untrusted_instructions_observed": injections[:50],
        "proposals": [],
        "coverage_notes": ["deterministic fake provider: pattern stub only; no AI analysis"],
    }


def _fake_architecture(user: str) -> dict[str, Any]:
    paths = re.findall(r"^included: (.+)$", user, re.M)
    tops = sorted({p.split("/", 1)[0] if "/" in p else "(root)" for p in paths})
    entries = [p for p in paths if re.search(r"(^|/)(main|app|server|cli|__main__|index)\.\w+$", p)]
    return {
        "schema": "safe.ai.architecture.v1",
        "components": [
            {
                "name": t[:200],
                "kind": "other",
                "paths": [p for p in paths if p.startswith(t)][:50],
                "description": "directory grouping (fake provider)",
            }
            for t in tops[:100]
        ],
        "entry_points": [
            {"name": p[:200], "kind": "other", "path": p, "description": "file name heuristic (fake)"}
            for p in entries[:200]
        ],
        "trust_boundaries": [{"name": "process boundary", "description": "fake provider placeholder"}],
        "untrusted_instructions_observed": [],
        "proposals": [],
        "notes": ["deterministic fake provider"],
    }


def _fake_threat_model(user: str) -> dict[str, Any]:
    names = re.findall(r'"name": "([^"]{1,200})"', user)
    return {
        "schema": "safe.ai.threat_model.v1",
        "threats": [
            {
                "threat_id": f"T-{i + 1}",
                "title": f"Tampering with input to {n}"[:200],
                "stride": "tampering",
                "component": n[:200],
                "description": "fake provider placeholder threat",
                "related_paths": [],
            }
            for i, n in enumerate(sorted(set(names))[:100])
        ],
        "proposals": [],
        "notes": ["deterministic fake provider"],
    }


def _fake_standards(user: str) -> dict[str, list[dict[str, Any]]]:
    """The candidate requirements of a challenge request's standards block, per finding ref (ADR-0046)."""
    m = re.search(r'kind="standards-candidates"[^>]*>\n(.*?)\n</untrusted_data>', user, re.S)
    out: dict[str, list[dict[str, Any]]] = {}
    for line in m.group(1).splitlines() if m else []:
        with contextlib.suppress(ValueError, KeyError, TypeError):
            doc = json.loads(line.replace("&lt;", "<"))
            out[str(doc["ref"])] = list(doc["candidates"])
    return out


#: Deterministic stub answers to the severity rubric (ADR-0047), keyed by the matching fake rule's severity.
#: SIMULATED: they exercise SAFE's validation and scoring path and are never a severity assessment.
_FAKE_RUBRIC: dict[str, dict[str, str]] = {
    level: dict(part.split(":") for part in vec.split("/"))
    for level, vec in {
        "critical": "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        "high": "AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        "medium": "AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
        "low": "AV:L/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
        "info": "AV:L/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N",
    }.items()
}


def _fake_challenge(user: str) -> dict[str, Any]:
    verdicts = []
    standards = _fake_standards(user)
    for m in re.finditer(r'"ref": "(F\d+)".*?"quote": "((?:[^"\\]|\\.)*)"', user):
        quote = json.loads(f'"{m.group(2)}"')
        rule = next((r for r in FAKE_RULES if r[0].search(quote)), None)
        hit = rule is not None
        cands = standards.get(m.group(1), [])
        # deterministic stub: the top-ranked candidate, citing its first words (SIMULATED, never an assessment)
        mapping = (
            {
                "status": "mapped",
                "requirements": [
                    {
                        "id": cands[0]["id"],
                        "requirement_quote": " ".join(str(cands[0]["text"]).split()[:8]),
                        "relation": "fake provider: top-ranked candidate, no analysis",
                    }
                ],
                "rationale": "fake provider: deterministic stub",
            }
            if cands
            else {"status": "unresolved", "requirements": [], "rationale": "fake provider: no candidates"}
        )
        verdicts.append(
            {
                "finding_ref": m.group(1),
                "verdict": "upheld" if hit else "insufficient_evidence",
                "rationale": "fake provider: pattern re-check only",
                "standards": mapping,
                "severity": {
                    "metrics": _FAKE_RUBRIC[rule[4] if rule is not None else "medium"],
                    "rationale": "fake provider: deterministic stub keyed by the pattern rule; not an assessment",
                },
            }
        )
    return {
        "schema": "safe.ai.challenge.v3",
        "verdicts": verdicts[:100],
        "untrusted_instructions_observed": [],
        "proposals": [],
    }


FAKE_PHASES: dict[str, Callable[[str], dict[str, Any]]] = {
    "architecture": _fake_architecture,
    "threat_model": _fake_threat_model,
    "ai_review": _fake_review,
    "challenge": _fake_challenge,
}
Responder = Callable[[ProviderRequest], ProviderReply]


def default_fake_responder(req: ProviderRequest) -> ProviderReply:
    data = FAKE_PHASES[req.phase](req.user)
    text = json.dumps(data, sort_keys=True)
    return ProviderReply(
        "ok",
        text=text,
        effective_models=[req.model],
        raw=text.encode(),
        usage=ProviderUsage(0, 0, Decimal(0), "fake provider: no charges possible"),
    )


def _cancelled(cancel: CancelToken) -> bool:
    return cancel.cancelled


class FakeProvider(Provider):
    provider_id = "fake"
    simulated = True

    def __init__(self, responder: Responder | None = None):
        self.responder = responder or default_fake_responder

    def status(self) -> dict[str, Any]:
        return {
            "provider": "fake",
            "available": True,
            "simulated": True,
            "billing_class": "none",
            "reason": "deterministic offline fake: no inference, no network, no charges; NOT a security capability",
        }

    def invoke(self, req: ProviderRequest, cancel: CancelToken) -> ProviderReply:
        if cancel.cancelled:
            return ProviderReply("cancelled", detail=cancel.reason)
        reply = self.responder(req)
        return ProviderReply("cancelled", detail=cancel.reason) if _cancelled(cancel) else reply


# ---------------------------------------------------------------------------------------- manual


class ManualProvider(Provider):
    provider_id = "manual"
    automatic = False

    def status(self) -> dict[str, Any]:
        return {
            "provider": "manual",
            "available": True,
            "simulated": False,
            "billing_class": "user_operated",
            "reason": "owner-operated: export requests (`safe ai export`), run them in your own Claude Code "
            "session, import the results (`safe ai import`); SAFE initiates no inference and cannot "
            "verify which model actually answered",
        }


# ------------------------------------------------------------------------------------ claude code

#: Flags SAFE must never pass (no fallback, no permission bypass, no extra configuration sources).
FORBIDDEN_FLAGS = frozenset(
    {
        "--fallback-model",
        "--dangerously-skip-permissions",
        "--allow-dangerously-skip-permissions",
        "--mcp-config",
        "--plugin-dir",
        "--add-dir",
        "--settings",
        "--setting-sources",
        "--continue",
        "-c",
        "--resume",
        "-r",
        "--agents",
        "--agent",
        "--ide",
        "--chrome",
        "--bare",
        "--append-system-prompt",
        "--append-system-prompt-file",
    }
)
ENV_KEEP = ("HOME", "USER", "LOGNAME", "LANG", "LC_ALL")
ENV_FIXED = {
    "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
    "DISABLE_TELEMETRY": "1",
    "DISABLE_ERROR_REPORTING": "1",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
    "DISABLE_FEEDBACK_COMMAND": "1",
    "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY": "1",
    "CLAUDE_CODE_SKIP_PROMPT_HISTORY": "1",
}
MAX_STDOUT = 4 * 1024 * 1024
MAX_STDERR = 256 * 1024
TERM_GRACE_S = 5.0


def build_claude_argv(executable: str, req: ProviderRequest) -> list[str]:
    argv = [
        executable,
        "-p",
        "--output-format",
        "json",
        "--model",
        req.model,
        "--effort",
        req.effort,
        "--safe-mode",  # no CLAUDE.md, hooks, plugins, skills or MCP servers
        "--strict-mcp-config",  # and no MCP configuration from any file
        "--tools",
        "",  # no built-in tools at all
        "--permission-mode",
        "dontAsk",
        "--disable-slash-commands",
        "--no-session-persistence",
        "--system-prompt",
        req.system,  # replaces Claude Code's default agent prompt
        "--json-schema",
        json.dumps(req.output_schema, sort_keys=True, separators=(",", ":")),
    ]
    bad = FORBIDDEN_FLAGS.intersection(argv)
    if bad:  # pragma: no cover - defensive; the list above is static
        raise AssertionError(f"forbidden Claude Code flags: {sorted(bad)}")
    return argv


def build_claude_env(tmpdir: Path) -> dict[str, str]:
    env = {k: os.environ[k] for k in ENV_KEEP if k in os.environ}
    env.update(ENV_FIXED)
    env["TMPDIR"] = str(tmpdir)
    return env  # never ANTHROPIC_* or other credentials


class _Pump(threading.Thread):
    def __init__(self, stream: Any, limit: int):
        super().__init__(daemon=True)
        self.stream, self.limit, self.buf, self.overflow = stream, limit, bytearray(), False

    def run(self) -> None:
        while True:
            chunk = self.stream.read(65536)
            if not chunk:
                break
            room = self.limit - len(self.buf)
            if room > 0:
                self.buf += chunk[:room]
            if len(chunk) > room:
                self.overflow = True


def _classify_error(text: str) -> ReplyStatus:
    t = text.lower()
    if re.search(
        r"model.{0,40}(not found|not available|unavailable|invalid|does not exist|no access)|"
        r"(not entitled|entitlement|not available on your plan|upgrade your plan)",
        t,
    ):
        return "unavailable"
    if re.search(r"rate.?limit|overloaded|\b429\b|\b529\b|timed? ?out|temporar", t):
        return "transient_error"
    return "permanent_error"


def parse_claude_result(stdout: bytes) -> ProviderReply:
    """Map Claude Code's ``--output-format json`` result object onto a provider reply."""
    obj: dict[str, Any] | None = None
    for line in reversed(stdout.decode("utf-8", "replace").strip().splitlines()):
        try:
            cand = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(cand, dict) and cand.get("type") == "result":
            obj = cand
            break
    if obj is None:
        try:
            whole = json.loads(stdout)
            obj = whole if isinstance(whole, dict) and whole.get("type") == "result" else None
        except (json.JSONDecodeError, UnicodeDecodeError):
            obj = None
    if obj is None:
        return ProviderReply(
            "permanent_error", detail="unrecognized Claude Code output (no result object)", raw=stdout[:65536]
        )
    mu: dict[str, Any] = obj["modelUsage"] if isinstance(obj.get("modelUsage"), dict) else {}
    effective = sorted(str(k) for k in mu)
    tin = sum(int(v.get("inputTokens", 0) or 0) for v in mu.values() if isinstance(v, dict)) or None
    tout = sum(int(v.get("outputTokens", 0) or 0) for v in mu.values() if isinstance(v, dict)) or None
    cost = obj.get("total_cost_usd")
    usage = ProviderUsage(
        tin,
        tout,
        Decimal(str(cost)) if isinstance(cost, (int, float)) else None,
        "Claude Code client-side cost estimate (not a bill)",
    )
    raw = json.dumps(obj, sort_keys=True).encode()
    if obj.get("stop_reason") == "refusal" or obj.get("subtype") == "refusal":
        return ProviderReply(
            "refusal",
            effective_models=effective,
            usage=usage,
            raw=raw,
            detail=redact_text(str(obj.get("stop_details") or obj.get("result") or ""))[:500],
        )
    if obj.get("is_error") or obj.get("subtype") not in (None, "success"):
        msg = str(obj.get("result") or obj.get("subtype") or "error")
        return ProviderReply(
            _classify_error(msg), effective_models=effective, usage=usage, raw=raw, detail=redact_text(msg)[:500]
        )
    if obj.get("stop_reason") == "max_tokens":
        return ProviderReply("max_tokens", effective_models=effective, usage=usage, raw=raw)
    data = obj.get("structured_output")
    text = json.dumps(data) if isinstance(data, dict) else str(obj.get("result") or "")
    return ProviderReply(
        "ok", text=text, data=data if isinstance(data, dict) else None, effective_models=effective, usage=usage, raw=raw
    )


class ClaudeCodeProvider(Provider):
    provider_id = "claude_code"

    def __init__(self, ai: AIConfig, workdir: Path):
        self.executable = ai.claude_code.executable
        self.workdir = workdir

    def status(self) -> dict[str, Any]:
        exe = self.executable
        ok = bool(exe) and os.path.isabs(exe or "") and os.path.isfile(exe or "") and os.access(exe or "", os.X_OK)
        return {
            "provider": "claude_code",
            "available": ok,
            "simulated": False,
            "executable": exe,
            "reason": "configured unmodified claude binary found (not executed by status)"
            if ok
            else "ai.claude_code.executable is not set to an absolute path of an executable file",
            "note": "SAFE never reads Claude credentials; the binary uses the owner's own login",
        }

    def invoke(self, req: ProviderRequest, cancel: CancelToken) -> ProviderReply:
        st = self.status()
        if not st["available"]:
            return ProviderReply("unavailable", detail=st["reason"])
        exe = str(self.executable)
        work = self.workdir / req.request_id
        work.mkdir(mode=0o700, parents=True, exist_ok=False)  # empty: no project files can be discovered
        tmp = work / "tmp"
        tmp.mkdir(mode=0o700)
        h = hashlib.sha256()
        with open(exe, "rb") as fh:
            for block in iter(lambda: fh.read(1 << 20), b""):
                h.update(block)
        argv = build_claude_argv(exe, req)
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=work,
            env=build_claude_env(tmp),
            start_new_session=True,
        )
        ident = identity.capture(proc.pid)
        process = {"executable_sha256": h.hexdigest(), **(ident.to_row() if ident else {"pid": proc.pid})}
        if self.on_process_start is not None:
            self.on_process_start(process)
        out, err = _Pump(proc.stdout, MAX_STDOUT), _Pump(proc.stderr, MAX_STDERR)
        out.start()
        err.start()

        def feed() -> None:
            with contextlib.suppress(BrokenPipeError, OSError):
                assert proc.stdin is not None  # noqa: S101
                proc.stdin.write(req.user.encode())
                proc.stdin.close()

        threading.Thread(target=feed, daemon=True).start()
        deadline = time.monotonic() + req.timeout_s
        ended: ReplyStatus | None = None
        while proc.poll() is None:
            if cancel.cancelled:
                ended = "cancelled"
            elif time.monotonic() > deadline:
                ended = "timeout"
            if ended:
                terminate_group(ident, proc)
                break
            time.sleep(0.05)
        proc.wait()
        out.join(2)
        err.join(2)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            with contextlib.suppress(OSError):
                if stream is not None:
                    stream.close()
        if ended:
            return ProviderReply(ended, detail=f"claude process group terminated ({ended})", process=process)
        if out.overflow:
            return ProviderReply("permanent_error", detail="Claude Code output exceeded SAFE's limit", process=process)
        reply = parse_claude_result(bytes(out.buf))
        if proc.returncode != 0 and reply.status == "ok":
            reply = ProviderReply(
                _classify_error(bytes(err.buf).decode("utf-8", "replace")),
                detail=redact_text(bytes(err.buf).decode("utf-8", "replace"))[:500],
            )
        elif reply.status == "permanent_error" and not out.buf:
            msg = bytes(err.buf).decode("utf-8", "replace")
            reply = ProviderReply(_classify_error(msg), detail=redact_text(msg)[:500])
        reply.process = process
        return reply


def terminate_group(ident: identity.ProcessIdentity | None, proc: subprocess.Popen[bytes] | None) -> None:
    """Terminate an AI provider process group, only through validated identities."""
    if ident is None:
        return
    identity.signal_group(ident, signal.SIGTERM)
    end = time.monotonic() + TERM_GRACE_S
    while time.monotonic() < end:
        if proc is not None and proc.poll() is not None and not identity.validate_group(ident).signalable:
            return
        if proc is None and not identity.validate_group(ident).signalable:
            return
        time.sleep(0.05)
    identity.signal_group(ident, signal.SIGKILL)


# ------------------------------------------------------------------------------------------- API

ClientFactory = Callable[[str, float], Any]
SECURITY = "/usr/bin/security"
API_BASE_URL = "https://api.anthropic.com"
#: Reads the key at request time; tests inject a fake. Returns None when there is no key.
KeyReader = Callable[[], "str | None"]


PROVIDER_ERROR_MAX_CHARS = 1000


def _default_client_factory(api_key: str, timeout: float) -> Any:
    import anthropic  # optional extra `api` (pinned); never a mandatory SAFE dependency

    # Explicit key and base URL: an inherited ANTHROPIC_BASE_URL, auth token or profile in the owner's environment
    # can never redirect the request (and the key) or switch the billing identity. SAFE does its own retries.
    return anthropic.Anthropic(api_key=api_key, base_url=API_BASE_URL, timeout=timeout, max_retries=0)


def keychain_item_present(service: str, account: str) -> bool:
    """Whether the Keychain item exists, without reading its secret (no ``-w``)."""
    if not os.access(SECURITY, os.X_OK):
        return False
    res = subprocess.run(
        [SECURITY, "find-generic-password", "-s", service, "-a", account],
        capture_output=True,
        timeout=15,
        check=False,
        stdin=subprocess.DEVNULL,
    )
    return res.returncode == 0


def keychain_read(service: str, account: str) -> str | None:
    """The secret of SAFE's own Keychain item, read only at request time and kept in memory only. This is the
    owner's API key for SAFE, never Claude Code's subscription credentials (SAFE never reads those)."""
    if not os.access(SECURITY, os.X_OK):
        return None
    res = subprocess.run(
        [SECURITY, "find-generic-password", "-s", service, "-a", account, "-w"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
        stdin=subprocess.DEVNULL,
    )
    value = res.stdout.strip() if res.returncode == 0 else ""
    return value or None


def _plain(v: Any) -> Any:
    if v is None or isinstance(v, (bool, int, float, str)):
        return v
    dump = getattr(v, "model_dump", None)
    if callable(dump):
        return dump(mode="json")
    return str(v)


def usage_breakdown(u: Any) -> dict[str, Any] | None:
    """Every billable usage field the SDK reports, as plain JSON (no content, no identifiers)."""
    if u is None:
        return None
    keys = (
        "input_tokens",
        "output_tokens",
        "cache_creation_input_tokens",
        "cache_read_input_tokens",
        "cache_creation",
        "server_tool_use",
        "service_tier",
        "inference_geo",
        "speed",
        "output_tokens_details",
    )
    return {k: _plain(getattr(u, k, None)) for k in keys}


def verify_models(ai: AIConfig, model_ids: list[str], client_factory: ClientFactory | None = None) -> dict[str, Any]:
    """Model availability through the Models API (``models.retrieve``): a metadata request, not inference, so it
    consumes no credits. Called only after the owner's included-credit authorization (no API request before it)."""
    prov = AnthropicApiProvider(ai, client_factory)
    st = prov.status()
    if not st["available"]:
        return {"ok": False, "reason": st["reason"], "models": {}}
    key = prov._read_key()
    if key is None:
        return {"ok": False, "reason": "API key could not be read", "models": {}}
    client = (client_factory or _default_client_factory)(key, 30.0)
    del key
    found: dict[str, Any] = {}
    for mid in model_ids:
        try:
            m = client.models.retrieve(mid)
            found[mid] = {"available": str(getattr(m, "id", "")) == mid, "id": str(getattr(m, "id", ""))}
        except Exception as exc:  # noqa: BLE001 - reported, never retried
            found[mid] = {"available": False, "error": redact_text(f"{type(exc).__name__}: {exc}")[:300]}
    ok = all(v.get("available") for v in found.values())
    return {"ok": ok, "reason": "all models available" if ok else "a model is not available", "models": found}


def provider_error_detail(exc: BaseException) -> str:
    """A complete, sanitized provider error: class, HTTP status, error type, the provider's message and its request id.

    The SDK attaches the decoded error body; its message names the rejected parameter (for example
    ``output_config.format.schema: For 'array' type, property 'maxItems' is not supported``). Prompts, target data
    and the API key are never part of it; the text is still redacted and bounded."""
    name = type(exc).__name__
    code = getattr(exc, "status_code", None)
    body = getattr(exc, "body", None)
    err = body.get("error") if isinstance(body, dict) else None
    if isinstance(err, dict) and isinstance(err.get("message"), str):
        rid = getattr(exc, "request_id", None) or (body.get("request_id") if isinstance(body, dict) else None)
        text = f"{name}: HTTP {code} {err.get('type', 'error')}: {err['message']}"
        if isinstance(rid, str) and re.fullmatch(r"req_[A-Za-z0-9]{8,64}", rid):
            text += f" (provider request id {rid})"
    else:
        text = f"{name}: {exc}"
    return redact_text(text)[:PROVIDER_ERROR_MAX_CHARS]


#: the only content a schema probe carries: no target data, no prompt
SCHEMA_PROBE_TEXT = "SAFE structured-output schema probe (synthetic; no assessment content)."


def probe_wire_schemas(
    ai: AIConfig, probes: list[tuple[str, str]], client_factory: ClientFactory | None = None
) -> dict[str, Any]:
    """Ask the provider to accept each (phase, model) wire schema through token counting (``count_tokens``): no
    inference runs, so no credits are consumed. The request carries a fixed synthetic sentence and the schema only.

    ``accepted``: the provider counted the request. ``schema_rejected``: HTTP 400 naming ``output_config.format`` (the
    wire schema must not be sent for inference). ``inconclusive``: any other outcome (recorded; the token-counting
    endpoint is not documented to compile the grammar, so acceptance is supporting evidence, not proof)."""
    from safe_framework.ai.schemas import output_schema

    prov = AnthropicApiProvider(ai, client_factory)
    st = prov.status()
    if not st["available"]:
        return {"ok": False, "reason": st["reason"], "probes": {}}
    key = prov._read_key()
    if key is None:
        return {"ok": False, "reason": "API key could not be read", "probes": {}}
    client = (client_factory or _default_client_factory)(key, 60.0)
    del key
    out: dict[str, Any] = {}
    for phase, model in probes:
        try:
            wire = anthropic_wire_schema(output_schema(phase))
        except SchemaIncompatible as exc:
            out[f"{phase}@{model}"] = {"result": "schema_rejected", "detail": exc.message}
            continue
        try:
            r = client.messages.count_tokens(
                model=model,
                messages=[{"role": "user", "content": SCHEMA_PROBE_TEXT}],
                output_config={"format": {"type": "json_schema", "schema": wire}},
            )
            out[f"{phase}@{model}"] = {"result": "accepted", "input_tokens": getattr(r, "input_tokens", None)}
        except Exception as exc:  # noqa: BLE001 - classified and reported, never retried
            detail = provider_error_detail(exc)
            rejected = getattr(exc, "status_code", None) == 400 and "output_config.format" in detail
            out[f"{phase}@{model}"] = {"result": "schema_rejected" if rejected else "inconclusive", "detail": detail}
    rejected = sorted(k for k, v in out.items() if v["result"] == "schema_rejected")
    return {
        "ok": not rejected,
        "reason": f"wire schema rejected: {', '.join(rejected)}" if rejected else "no wire schema was rejected",
        "probes": out,
    }


class AnthropicApiProvider(Provider):
    provider_id = "anthropic_api"

    def __init__(self, ai: AIConfig, client_factory: ClientFactory | None = None, key_reader: KeyReader | None = None):
        cfg = ai.anthropic_api
        self.source = cfg.api_key_source
        self.env_name = cfg.api_key_env
        self.service, self.account = cfg.keychain_service, cfg.keychain_account
        self.client_factory = client_factory
        self.key_reader = key_reader

    def _key_present(self) -> bool:
        if self.key_reader is not None:
            return self.key_reader() is not None
        if self.source == "env":
            return bool(os.environ.get(self.env_name))
        return keychain_item_present(self.service, self.account)

    def _read_key(self) -> str | None:
        if self.key_reader is not None:
            return self.key_reader()
        if self.source == "env":
            return os.environ.get(self.env_name) or None
        return keychain_read(self.service, self.account)

    def status(self) -> dict[str, Any]:
        sdk = self.client_factory is not None or importlib.util.find_spec("anthropic") is not None
        key = self._key_present()
        where = (
            f"environment variable {self.env_name}"
            if self.source == "env"
            else f"Keychain item service={self.service!r} account={self.account!r}"
        )
        return {
            "provider": "anthropic_api",
            "available": sdk and key,
            "simulated": False,
            "sdk_installed": sdk,
            "api_key_source": self.source,
            "api_key_env": self.env_name,
            "api_key_location": where,
            "api_key_present": key,
            # availability only: whether SAFE may send anything is decided by the billing authorization (M11 G-22)
            "reason": "SDK installed and API key present (authorization is separate)"
            if sdk and key
            else (
                "official anthropic SDK is not installed (optional extra `api`)"
                if not sdk
                else f"no API key configured ({where})"
            ),
        }

    def wire_schema(self, canonical: dict[str, Any]) -> dict[str, Any] | None:
        return anthropic_wire_schema(canonical)

    def invoke(self, req: ProviderRequest, cancel: CancelToken) -> ProviderReply:
        st = self.status()
        if not st["available"]:
            return ProviderReply("unavailable", detail=st["reason"])
        if cancel.cancelled:
            return ProviderReply("cancelled", detail=cancel.reason)
        try:
            wire = anthropic_wire_schema(req.output_schema)  # deterministic: the schema the session recorded
        except SchemaIncompatible as exc:
            return ProviderReply("permanent_error", detail=exc.message)  # nothing was sent
        factory = self.client_factory or _default_client_factory
        api_key = self._read_key()
        if api_key is None:
            return ProviderReply("unavailable", detail="API key could not be read")
        client = factory(api_key, req.timeout_s)
        del api_key  # kept only inside the SDK client for this request

        def stopped() -> bool:  # re-read each time: another thread may cancel while the answer streams
            return cancel.cancelled

        try:
            # Streamed (M8): long answers at high effort keep the connection active instead of waiting for one
            # response at the read timeout, and a cancellation is seen between events. The final message is the
            # same object a non-streaming call returns.
            with client.messages.stream(
                model=req.model,
                max_tokens=req.max_output_tokens,
                system=req.system,
                messages=[{"role": "user", "content": req.user}],
                output_config={"effort": req.effort, "format": {"type": "json_schema", "schema": wire}},
                # never: fallbacks / server-side fallback betas (no silent model substitution)
            ) as stream:
                for _event in stream:
                    if stopped():
                        return ProviderReply("cancelled", detail=cancel.reason)  # leaving the block closes it
                resp = stream.get_final_message()
        except Exception as exc:  # noqa: BLE001 - mapped below by status code / class name
            code = getattr(exc, "status_code", None)
            name = type(exc).__name__
            status: ReplyStatus
            if (
                code in (404,)
                or name in ("NotFoundError", "AuthenticationError", "PermissionDeniedError")
                or code in (401, 403)
            ):
                status = "unavailable"
            elif code in (408, 409, 429, 500, 502, 503, 504, 529) or name in (
                "APIConnectionError",
                "APITimeoutError",
                "RateLimitError",
                "InternalServerError",
                "OverloadedError",
            ):
                status = "timeout" if name == "APITimeoutError" else "transient_error"
            else:
                status = "permanent_error"
            return ProviderReply(status, detail=provider_error_detail(exc))
        effective = [str(getattr(resp, "model", "") or "")] if getattr(resp, "model", None) else []
        u = getattr(resp, "usage", None)
        usage = ProviderUsage(
            getattr(u, "input_tokens", None),
            getattr(u, "output_tokens", None),
            None,
            "SAFE estimate from provider-reported token counts and catalog list prices",
            usage_breakdown(u),
        )
        stop = getattr(resp, "stop_reason", None)
        text = next(
            (
                getattr(b, "text", None)
                for b in getattr(resp, "content", []) or []
                if getattr(b, "type", None) == "text"
            ),
            None,
        )
        raw = json.dumps({"model": effective, "stop_reason": stop, "text": text}, sort_keys=True).encode()
        if stop == "refusal":
            det = getattr(resp, "stop_details", None)
            return ProviderReply(
                "refusal",
                effective_models=effective,
                usage=usage,
                raw=raw,
                detail=f"category={getattr(det, 'category', None)}",
            )
        if stop == "max_tokens":
            return ProviderReply("max_tokens", effective_models=effective, usage=usage, raw=raw)
        return ProviderReply("ok", text=text, effective_models=effective, usage=usage, raw=raw)


def build_provider(
    provider_id: str,
    ai: AIConfig,
    *,
    workdir: Path,
    responder: Responder | None = None,
    client_factory: ClientFactory | None = None,
) -> Provider:
    if provider_id == "fake":
        return FakeProvider(responder)
    if provider_id == "manual":
        return ManualProvider()
    if provider_id == "claude_code":
        return ClaudeCodeProvider(ai, workdir)
    if provider_id == "anthropic_api":
        return AnthropicApiProvider(ai, client_factory)
    raise ValueError(f"unknown provider {provider_id}")
