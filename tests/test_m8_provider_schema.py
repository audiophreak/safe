"""Provider wire schemas for structured output (ADR-0045) and the bounded pilot recovery.

The live pilot of 2026-12-05 was rejected by the Messages API (HTTP 400 invalid_request_error) because SAFE sent its
canonical response schema, whose bounds the API does not support (``maxItems`` on arrays, ``minimum``/``maximum`` on
integers). These tests pin the fix: every phase sends an audited wire schema derived by the official SDK helper,
every canonical constraint survives in a description and is still enforced on the response, provider errors are
recorded completely, and the failed pilot can be replaced only under the bounded recovery conditions.
"""

from __future__ import annotations

import copy
import json
import sqlite3
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import anthropic
import httpx
import jsonschema
import pytest

from safe_framework.ai import session as S
from safe_framework.ai.providers import provider_error_detail
from safe_framework.ai.schemas import RESPONSE_MODELS, output_schema, parse_response
from safe_framework.ai.wire import (
    DESCRIBED_KEYWORDS,
    MAX_OPTIONAL_PROPERTIES,
    MAX_UNION_PROPERTIES,
    SchemaIncompatible,
    anthropic_wire_schema,
    audit_wire_schema,
    wire_sha256,
)
from safe_framework.engine.controller import Engine
from safe_framework.errors import ValidationFailed
from tests.conftest import ConfigWriter
from tests.m4_fixtures import (
    add_scanner_findings,
    make_target,
    set_policy,
    standard_scanner_findings,
    static_assessment,
)
from tests.test_m4_ai import FakeAnthropic, _FakeStream, api_config, rows

#: the authorized Stage C manifest (owner authorization of 2026-12-05T16:23:41Z); the wire fix must not change it
AUTHORIZED_MANIFEST_SHA256 = "139d9b2ff29ba4f7dc82383b62724be7f32fa2ee5e74984db7d46617add0588d"
UNSUPPORTED_BY_API = {
    "minimum": "integer",
    "maximum": "integer",
    "exclusiveMinimum": "number",
    "exclusiveMaximum": "number",
    "multipleOf": "number",
    "minLength": "string",
    "maxLength": "string",
    "maxItems": "array",
    "uniqueItems": "array",
}
REQUEST_ID = "req_011TestSchemaRejection0001"


@pytest.fixture
def aid(engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    t = make_target(engine, tmp_path)
    a = static_assessment(engine, t, monkeypatch, tmp_path)
    add_scanner_findings(engine, a, standard_scanner_findings())
    set_policy(engine, t)
    return a


def bad_request(message: str) -> anthropic.BadRequestError:
    """The SDK's own exception, as the live API raised it on 2026-12-05."""
    req = httpx.Request("POST", "https://api.anthropic.invalid/v1/messages")
    resp = httpx.Response(400, request=req, headers={"request-id": REQUEST_ID})
    body = {"type": "error", "error": {"type": "invalid_request_error", "message": message}, "request_id": REQUEST_ID}
    return anthropic.BadRequestError(f"Error code: 400 - {body}", response=resp, body=body)


def api_rejection(schema: Any) -> str | None:
    """Emulates the documented API rules (independently of SAFE's audit): the first unsupported keyword found."""
    if isinstance(schema, dict):
        for k, t in UNSUPPORTED_BY_API.items():
            if k in schema:
                return f"output_config.format.schema: For '{t}' type, property '{k}' is not supported"
        if schema.get("minItems", 0) > 1:
            return (
                "output_config.format.schema: For 'array' type, 'minItems' values other than 0 or 1 are not supported"
            )
        if schema.get("type") == "object" and schema.get("additionalProperties") is not False:
            return (
                "output_config.format.schema: For 'object' type, 'additionalProperties' must be explicitly set to false"
            )
        for v in schema.values():
            if (m := api_rejection(v)) is not None:
                return m
    elif isinstance(schema, list):
        for v in schema:
            if (m := api_rejection(v)) is not None:
                return m
    return None


def api_violations(schema: Any) -> set[str]:
    """Every keyword the documented API rules reject anywhere in ``schema``."""
    out: set[str] = set()
    if isinstance(schema, dict):
        out |= {k for k in UNSUPPORTED_BY_API if k in schema}
        if schema.get("minItems", 0) > 1:
            out.add("minItems")
        for v in schema.values():
            out |= api_violations(v)
    elif isinstance(schema, list):
        for v in schema:
            out |= api_violations(v)
    return out


def emulating_api(kw: dict[str, Any]) -> None:
    if (msg := api_rejection(kw["output_config"]["format"]["schema"])) is not None:
        raise bad_request(msg)


def pairs(c: Any, w: Any) -> Any:
    """Corresponding (canonical, wire) schema nodes."""
    if not (isinstance(c, dict) and isinstance(w, dict)):
        return
    yield c, w
    for key in ("properties", "$defs"):
        for name, sub in (c.get(key) or {}).items():
            yield from pairs(sub, (w.get(key) or {}).get(name))
    if "items" in c:
        yield from pairs(c["items"], w.get("items"))
    for key in ("anyOf", "oneOf", "allOf"):
        for i, sub in enumerate(c.get(key) or []):
            target = w.get("anyOf" if key == "oneOf" else key) or []
            yield from pairs(sub, target[i] if i < len(target) else None)


# ------------------------------------------------------------------------------- every inference phase


@pytest.mark.parametrize("phase", sorted(RESPONSE_MODELS))
def test_every_phase_wire_schema_is_accepted_and_keeps_every_constraint(phase: str) -> None:
    canonical = output_schema(phase)
    before = copy.deepcopy(canonical)
    assert api_rejection(canonical) is not None  # the canonical schema is what the API rejected
    wire = anthropic_wire_schema(canonical)
    assert canonical == before  # the canonical schema is never modified
    assert api_rejection(wire) is None
    counts = audit_wire_schema(wire)
    assert counts["optional_properties"] <= MAX_OPTIONAL_PROPERTIES
    assert counts["union_properties"] <= MAX_UNION_PROPERTIES
    moved = 0
    for c, w in pairs(canonical, wire):
        assert w is not None
        if c.get("type") == "object":
            assert set(w["properties"]) == set(c["properties"])  # nothing dropped, nothing added
            assert w.get("required", []) == c.get("required", [])
            assert w["additionalProperties"] is False
        for k in ("enum", "const"):
            if k in c:
                assert w[k] == c[k]
        for k in DESCRIBED_KEYWORDS:
            if k in c:
                assert f"{k}: {c[k]}" in w.get("description", ""), (phase, k)  # the model still sees it
                moved += 1
        if c.get("minItems", 0) == 1:
            assert w["minItems"] == 1  # the API enforces minItems 0/1 itself
    assert moved > 0


@pytest.mark.parametrize("phase", sorted(RESPONSE_MODELS))
def test_wire_schema_is_deterministic_for_both_models(phase: str) -> None:
    # Fable 5.2 and Opus 5.5 receive the same wire schema: it depends on the phase only, never on the model
    assert anthropic_wire_schema(output_schema(phase)) == anthropic_wire_schema(output_schema(phase))


def test_the_pilot_failure_is_reproduced_and_fixed_for_architecture_and_review() -> None:
    # the keywords the live API named on 2026-12-05 (it reports only the first one it meets)
    assert "maxItems" in api_violations(output_schema("architecture"))
    assert {"minimum", "maximum"} <= api_violations(output_schema("ai_review"))
    for phase in ("architecture", "ai_review"):
        assert api_rejection(anthropic_wire_schema(output_schema(phase))) is None


# ------------------------------------------------------------------------------- synthetic schemas

SYNTHETIC = {
    "type": "object",
    "title": "Synthetic",
    "additionalProperties": True,
    "properties": {
        "count": {"type": "integer", "minimum": 1, "maximum": 10, "multipleOf": 2},
        "ratio": {"type": "number", "exclusiveMinimum": 0, "exclusiveMaximum": 1},
        "name": {"type": "string", "minLength": 1, "maxLength": 20, "pattern": "^[a-z]+$"},
        "email": {"type": "string", "format": "email"},
        "blob": {"type": "string", "format": "binary"},
        "tags": {"type": "array", "items": {"type": "string"}, "minItems": 3, "maxItems": 5, "uniqueItems": True},
        "one": {"type": "array", "items": {"type": "string"}, "minItems": 1},
        "child": {"$ref": "#/$defs/Child"},
        "choice": {"oneOf": [{"type": "string"}, {"type": "integer", "maximum": 3}]},
    },
    "required": ["count", "child"],
    "$defs": {
        "Child": {
            "type": "object",
            "properties": {"inner": {"type": "array", "items": {"type": "integer", "minimum": 0}, "maxItems": 2}},
            "required": ["inner"],
        }
    },
}


def test_synthetic_numeric_string_array_nested_and_reference_constraints() -> None:
    wire = anthropic_wire_schema(SYNTHETIC)
    assert api_rejection(wire) is None
    p = wire["properties"]
    assert "minimum: 1" in p["count"]["description"] and "multipleOf: 2" in p["count"]["description"]
    assert "exclusiveMaximum: 1" in p["ratio"]["description"]
    assert "pattern: ^[a-z]+$" in p["name"]["description"] and "maxLength: 20" in p["name"]["description"]
    assert p["email"]["format"] == "email"  # supported format kept
    assert "format" not in p["blob"] and "format: binary" in p["blob"]["description"]  # unsupported: described
    assert "minItems" not in p["tags"] and "minItems: 3" in p["tags"]["description"]
    assert "uniqueItems: True" in p["tags"]["description"]
    assert p["one"]["minItems"] == 1
    assert p["child"] == {"$ref": "#/$defs/Child"}
    assert "maxItems: 2" in wire["$defs"]["Child"]["properties"]["inner"]["description"]
    assert wire["$defs"]["Child"]["additionalProperties"] is False and wire["additionalProperties"] is False
    assert "anyOf" in p["choice"] and "oneOf" not in p["choice"]
    assert wire["required"] == ["count", "child"]


@pytest.mark.parametrize(
    ("schema", "needle"),
    [
        (
            {"type": "object", "properties": {"n": {"type": "integer", "maximum": 3}}, "additionalProperties": False},
            "maximum",
        ),
        ({"type": "object", "properties": {}}, "additionalProperties must be false"),
        (
            {
                "type": "object",
                "properties": {"a": {"type": "array", "items": {"type": "string"}, "minItems": 2}},
                "additionalProperties": False,
            },
            "minItems 2",
        ),
        ({"type": "string", "format": "binary"}, "format 'binary'"),
        ({"anyOf": [{"type": "string"}], "type": "string"}, "anyOf together with type"),
        ({"$ref": "https://example.invalid/schema.json"}, "not a local definition"),
        (
            {
                "$defs": {
                    "N": {"type": "object", "properties": {"n": {"$ref": "#/$defs/N"}}, "additionalProperties": False}
                },
                "$ref": "#/$defs/N",
            },
            "recursive",
        ),
        (
            {
                "type": "object",
                "additionalProperties": False,
                "properties": {f"p{i}": {"type": "string"} for i in range(MAX_OPTIONAL_PROPERTIES + 1)},
            },
            "optional properties",
        ),
        (
            {
                "type": "object",
                "additionalProperties": False,
                "required": [f"u{i}" for i in range(MAX_UNION_PROPERTIES + 1)],
                "properties": {
                    f"u{i}": {"anyOf": [{"type": "string"}, {"type": "null"}]} for i in range(MAX_UNION_PROPERTIES + 1)
                },
            },
            "union-typed",
        ),
    ],
)
def test_audit_refuses_what_the_api_would_reject(schema: dict[str, Any], needle: str) -> None:
    with pytest.raises(SchemaIncompatible, match="refused before sending") as e:
        audit_wire_schema(schema)
    assert needle in e.value.message


# ------------------------------------------------------------------------------- canonical validation

GOOD_REVIEW = {
    "schema": "safe.ai.review.v1",
    "findings": [
        {
            "title": "Command built from request input",
            "description": "The handler passes a request value to a shell.",
            "category": "command_injection",
            "proposed_severity": "high",
            "confidence": "medium",
            "cwe": ["CWE-78"],
            "evidence": [{"chunk_id": "c0001", "path": "app.py", "start_line": 3, "end_line": 4, "quote": "run(x)"}],
        }
    ],
}


def _mutate(path: list[Any], value: Any) -> dict[str, Any]:
    d = copy.deepcopy(GOOD_REVIEW)
    node: Any = d
    for k in path[:-1]:
        node = node[k]
    node[path[-1]] = value
    return d


@pytest.mark.parametrize(
    "bad",
    [
        _mutate(["findings", 0, "evidence", 0, "start_line"], 0),  # minimum 1
        _mutate(["findings", 0, "evidence", 0, "chunk_id"], "chunk-1"),  # pattern
        _mutate(["findings", 0, "title"], "x" * 201),  # maxLength 200
        _mutate(["findings", 0, "title"], ""),  # minLength 1
        _mutate(["findings", 0, "cwe"], ["CWE-78"] * 6),  # maxItems 5
        _mutate(["findings", 0, "cwe"], ["78"]),  # pattern
        _mutate(["findings"], [GOOD_REVIEW["findings"][0]] * 51),  # maxItems 50
    ],
)
def test_responses_valid_on_the_wire_but_violating_canonical_constraints_are_rejected(bad: dict[str, Any]) -> None:
    wire = anthropic_wire_schema(output_schema("ai_review"))
    jsonschema.validate(bad, wire)  # the provider's constrained decoding could produce it
    with pytest.raises(ValidationFailed, match="does not match ai_review schema"):
        parse_response("ai_review", json.dumps(bad))
    parse_response("ai_review", json.dumps(GOOD_REVIEW))  # the unmodified answer is valid


# ------------------------------------------------------------------------------- adapter and session


class CountingStream(_FakeStream):
    iterated = 0

    def __iter__(self) -> Any:
        for e in range(self.events):
            CountingStream.iterated += 1
            yield e


class StreamingApi(FakeAnthropic):
    def stream(self, **kw: Any) -> _FakeStream:
        return CountingStream(self.create(**kw), events=3)


def test_streamed_session_sends_audited_wire_schemas_and_records_them(
    engine: Engine, aid: str, configure: ConfigWriter, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = api_config(configure, max_retries=0)
    monkeypatch.setenv("SAFE_TEST_API_KEY", "test-key-not-real-0123456789")
    client = StreamingApi(behave=emulating_api)
    CountingStream.iterated = 0
    st = S.approve_session(
        eng,
        (s := S.start_session(eng, aid, provider="anthropic_api"))["session_id"],
        s["manifest_sha256"],
        actor="test",
    )
    st = S.run_session(eng, st["session_id"], client_factory=lambda k, t: client)
    assert st["state"] == "COMPLETED_WITH_LIMITATIONS", st["state_reason"]
    assert client.calls and CountingStream.iterated == 3 * len(client.calls)  # every answer was streamed
    reqs = rows(eng, "SELECT state, request_evidence_id FROM ai_requests WHERE session_id=?", st["session_id"])
    assert {r["state"] for r in reqs} == {"succeeded"}
    sent = [c["output_config"]["format"]["schema"] for c in client.calls]
    assert all(api_rejection(s) is None for s in sent)
    for r in reqs:
        rel = rows(eng, "SELECT relpath FROM evidence WHERE id=?", r["request_evidence_id"])[0]["relpath"]
        payload = json.loads((eng.layout.assessment_dir(aid) / rel).read_bytes())
        wire = payload["provider_wire_schema"]
        assert wire["schema"] in sent and wire["sha256"] == wire_sha256(wire["schema"])  # exactly what was sent
        assert wire["schema"] == anthropic_wire_schema(payload["output_schema"])  # canonical kept beside it


def test_wire_valid_answer_violating_the_canonical_schema_is_invalid_output_not_retried(
    engine: Engine, aid: str, configure: ConfigWriter, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = api_config(configure, max_retries=0)
    monkeypatch.setenv("SAFE_TEST_API_KEY", "test-key-not-real-0123456789")
    bad = _mutate(["findings", 0, "evidence", 0, "start_line"], 0)

    def behave(kw: dict[str, Any]) -> Any:
        emulating_api(kw)
        if kw["output_config"]["format"]["schema"]["title"] != "ReviewResponse":
            return None
        jsonschema.validate(bad, kw["output_config"]["format"]["schema"])
        return SimpleNamespace(
            model=kw["model"],
            stop_reason="end_turn",
            stop_details=None,
            content=[SimpleNamespace(type="text", text=json.dumps(bad))],
            usage=SimpleNamespace(
                input_tokens=100,
                output_tokens=50,
                cache_creation_input_tokens=0,
                cache_read_input_tokens=0,
                service_tier="standard",
                inference_geo="global",
                speed="standard",
            ),
        )

    client = FakeAnthropic(behave=behave)
    s = S.start_session(eng, aid, provider="anthropic_api")
    S.approve_session(eng, s["session_id"], s["manifest_sha256"], actor="test")
    st = S.run_session(eng, s["session_id"], client_factory=lambda k, t: client)
    review = rows(
        eng, "SELECT state, reason FROM ai_requests WHERE session_id=? AND unit_key LIKE 'rev-%'", st["session_id"]
    )
    assert review and all(r["state"] == "invalid_output" for r in review)
    assert any("start_line" in str(r["reason"]) for r in review)
    units = rows(
        eng, "SELECT state, attempts FROM ai_work_units WHERE session_id=? AND unit_key LIKE 'rev-%'", st["session_id"]
    )
    assert all(u["state"] == "INVALID" and u["attempts"] == 1 for u in units)  # rejected, never retried
    assert rows(eng, "SELECT count(*) n FROM ai_findings WHERE session_id=?", st["session_id"])[0]["n"] == 0


def test_http_400_is_recorded_completely_and_never_retried(
    engine: Engine, aid: str, configure: ConfigWriter, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = api_config(configure, max_retries=1)  # even with a retry allowance, a 400 is permanent
    monkeypatch.setenv("SAFE_TEST_API_KEY", "test-key-not-real-0123456789")
    msg = "output_config.format.schema: For 'integer' type, properties maximum, minimum are not supported"

    def reject(kw: dict[str, Any]) -> Any:
        raise bad_request(msg)

    client = FakeAnthropic(behave=reject)
    s = S.start_session(eng, aid, provider="anthropic_api")
    S.approve_session(eng, s["session_id"], s["manifest_sha256"], actor="test")
    st = S.run_session(eng, s["session_id"], client_factory=lambda k, t: client)
    reqs = rows(
        eng,
        "SELECT unit_key, state, reason, provider_input_tokens, est_cost_usd, charged_estimate_usd "
        "FROM ai_requests WHERE session_id=?",
        st["session_id"],
    )
    assert reqs and len(reqs) == len(client.calls) == len({r["unit_key"] for r in reqs})  # one attempt per unit
    for r in reqs:
        assert r["state"] == "failed" and msg in r["reason"] and REQUEST_ID in r["reason"] and "HTTP 400" in r["reason"]
        assert r["provider_input_tokens"] is None
        assert r["charged_estimate_usd"] == r["est_cost_usd"]  # no usage reported: the reservation stays charged
    assert "test-key-not-real" not in json.dumps(reqs)


def test_provider_error_detail_is_complete_bounded_and_redacted() -> None:
    long = "output_config.format.schema: " + "x" * 2000
    d = provider_error_detail(bad_request(long))
    assert d.startswith("BadRequestError: HTTP 400 invalid_request_error: output_config.format.schema")
    assert len(d) <= 1000
    d2 = provider_error_detail(bad_request("For 'array' type, property 'maxItems' is not supported"))
    assert d2.endswith(f"(provider request id {REQUEST_ID})") and "maxItems" in d2
    assert provider_error_detail(RuntimeError("plain")) == "RuntimeError: plain"


def test_incompatible_wire_schema_sends_and_records_nothing(
    engine: Engine, aid: str, configure: ConfigWriter, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = api_config(configure, max_retries=0)
    monkeypatch.setenv("SAFE_TEST_API_KEY", "test-key-not-real-0123456789")
    from safe_framework.ai import providers

    def refuse(self: Any, canonical: dict[str, Any]) -> dict[str, Any]:
        raise SchemaIncompatible("provider wire schema refused before sending: $: keyword 'maximum' is not supported")

    monkeypatch.setattr(providers.AnthropicApiProvider, "wire_schema", refuse)
    client = FakeAnthropic()
    s = S.start_session(eng, aid, provider="anthropic_api")
    S.approve_session(eng, s["session_id"], s["manifest_sha256"], actor="test")
    st = S.run_session(eng, s["session_id"], client_factory=lambda k, t: client)
    assert client.calls == [] and rows(eng, "SELECT * FROM ai_requests WHERE session_id=?", st["session_id"]) == []
    assert all(
        u["state"] in ("FAILED", "SKIPPED")
        for u in rows(eng, "SELECT state FROM ai_work_units WHERE session_id=?", st["session_id"])
    )


# ------------------------------------------------------------------------------- authorization and recovery


def test_the_wire_fix_leaves_the_authorized_manifest_unchanged() -> None:
    from tools.m8_stage_c import manifest, manifest_sha256, wire_schema_problems

    assert manifest_sha256() == AUTHORIZED_MANIFEST_SHA256
    assert "output_schema" not in json.dumps(manifest())  # schemas are not a bound input of the authorization
    assert wire_schema_problems() == []


_OPEN: list[sqlite3.Connection] = []


@pytest.fixture(autouse=True)
def _close_ledgers() -> Any:
    yield
    while _OPEN:
        _OPEN.pop().close()


def _ledger_db(rows_: list[tuple[Any, ...]], pilot_state: str = "COMPLETED_WITH_LIMITATIONS") -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    _OPEN.append(conn)
    conn.execute("CREATE TABLE ai_sessions(id TEXT, state TEXT)")
    conn.execute(
        "CREATE TABLE ai_requests(session_id TEXT, billing_class TEXT, state TEXT, reason TEXT, "
        "provider_input_tokens INT, provider_output_tokens INT, usage_json TEXT, response_evidence_id TEXT, "
        "charged_estimate_usd TEXT, created_at TEXT)"
    )
    conn.execute("INSERT INTO ai_sessions VALUES ('ais_pilot', ?), ('ais_next', 'READY')", (pilot_state,))
    conn.executemany("INSERT INTO ai_requests VALUES (?,?,?,?,?,?,?,?,?,?)", rows_)
    return conn


REJECTED = (
    "ais_pilot",
    "included_credits",
    "failed",
    "BadRequestError: Error code: 400 - {'type': 'error', 'error': {'type': 'invalid_request_error', 'message': "
    "\"output_config.format.schema: For 'array' type, property 'maxItems' is not supported\"}}",
    None,
    None,
    None,
    None,
    "1.31",
    "2026-12-05T16:24:41+00:00",
)
STATE = {"sessions": [{"session": "ais_pilot"}, {"session": "ais_next"}]}
IC = SimpleNamespace(consumption_authorized_at="2026-12-05T16:23:41Z", consumption_ceiling_usd=Decimal("40.00"))


def test_recovery_is_permitted_only_for_a_pilot_rejected_before_inference() -> None:
    from tools.m8_stage_c import pilot_recovery_blockers

    assert pilot_recovery_blockers(_ledger_db([REJECTED, REJECTED]), dict(STATE), IC) == []
    # a pilot that reached the model is evidence, not a recoverable rejection
    answered = (*REJECTED[:4], 1000, 200, '{"input_tokens": 1000}', None, "0.10", REJECTED[9])
    assert any(
        "reached inference" in b for b in pilot_recovery_blockers(_ledger_db([REJECTED, answered]), dict(STATE), IC)
    )
    timeout = (
        "ais_pilot",
        "included_credits",
        "timeout",
        "APITimeoutError",
        None,
        None,
        None,
        None,
        "1.31",
        REJECTED[9],
    )
    assert pilot_recovery_blockers(_ledger_db([timeout]), dict(STATE), IC)
    assert pilot_recovery_blockers(_ledger_db([]), dict(STATE), IC)  # nothing to recover
    assert pilot_recovery_blockers(_ledger_db([REJECTED], "RUNNING"), dict(STATE), IC)
    # at most one replacement, never after acceptance, never after later sessions ran
    assert pilot_recovery_blockers(_ledger_db([REJECTED]), {**STATE, "pilot_attempts": [{}]}, IC)
    assert pilot_recovery_blockers(_ledger_db([REJECTED]), {**STATE, "pilot_accepted": True}, IC)
    later = ("ais_next", *REJECTED[1:])
    assert any(
        "later manifest sessions" in b for b in pilot_recovery_blockers(_ledger_db([REJECTED, later]), dict(STATE), IC)
    )


def test_recovery_keeps_cumulative_accounting_against_the_authorized_ceiling() -> None:
    from tools.m8_stage_c import pilot_recovery_blockers

    # USD 2.62 recorded: 37.38 left >= worst case 37.06 -> permitted under the existing authorization
    assert pilot_recovery_blockers(_ledger_db([REJECTED, REJECTED]), dict(STATE), IC) == []
    # USD 3.00 recorded: 37.00 left < 37.06 -> a new authorization is required, nothing is regenerated
    heavy = (*REJECTED[:8], "1.50", REJECTED[9])
    found = pilot_recovery_blockers(_ledger_db([heavy, heavy]), dict(STATE), IC)
    assert any("a new authorization is required" in b for b in found)
    # consumption before the authorization does not count against it
    earlier = (*REJECTED[:9], "2026-12-04T10:00:00+00:00")
    assert pilot_recovery_blockers(_ledger_db([earlier, REJECTED, REJECTED]), dict(STATE), IC) == []


@pytest.mark.usefixtures("stage_c_current_prompts")
def test_pilot_rejection_blocks_then_bounded_recovery_resumes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """End to end with the SDK-shaped fake: the live failure reproduced, the pilot gate stops everything, the bounded
    recovery replaces the pilot (failed session kept), the run completes, and the failed pilot scores as pending."""
    import yaml
    from tools import m8_credit_setup, m8_stage_c

    from safe_framework.engine import controller
    from safe_framework.scanners.sandbox import sandbox_available

    if (why := sandbox_available()) is not None:
        pytest.skip(f"static assessments need the scanner sandbox: {why}")
    empty = tmp_path / "no-tools"
    empty.mkdir()
    monkeypatch.setenv("SAFE_TOOLS_DIR", str(empty))
    home = tmp_path / "stage-c"
    home.mkdir()
    monkeypatch.setenv("SAFE_STATE_DIR", str(home / "state"))
    monkeypatch.setenv("SAFE_EVIDENCE_DIR", str(home / "evidence"))
    controller.initialize()
    answers = iter(["SAFE eval", "100", "2099-01-31", "0", "no", "no", "45"])
    assert m8_credit_setup.verify(home, read=lambda _p: next(answers)) == 0
    assert m8_credit_setup.authorize(home, read=lambda _p: f"AUTHORIZE 40.00 {m8_stage_c.manifest_sha256()[:12]}") == 0
    cfg_path = home / "state" / "config.yaml"
    cfg = yaml.safe_load(cfg_path.read_text())
    cfg["ai"]["anthropic_api"] = {"api_key_source": "env", "api_key_env": "SAFE_TEST_API_KEY"}
    cfg_path.write_text(yaml.safe_dump(cfg))
    monkeypatch.setenv("SAFE_TEST_API_KEY", "test-key-not-real-0123456789")
    # 1. the defect as it happened live: the provider rejects the pilot's schemas
    msgs = iter(
        [
            "output_config.format.schema: For 'array' type, property 'maxItems' is not supported",
            "output_config.format.schema: For 'integer' type, properties maximum, minimum are not supported",
        ]
    )

    def defect(kw: dict[str, Any]) -> Any:
        m = next(msgs, None)
        if m is not None:
            raise bad_request(m)
        return None

    first = FakeAnthropic(behave=defect)
    first.count_behave = emulating_api  # the corrected wire schemas pass the no-inference probe
    assert m8_stage_c.run(home, client_factory=lambda k, t: first) == m8_stage_c.WAITING
    out = capsys.readouterr().out
    assert "pilot_stop=" in out and "'maxItems' is not supported" in out and REQUEST_ID in out
    assert "pilot_recovery=permitted" in out
    sent_before = len(first.calls)
    state = json.loads((home / "stage-c.json").read_text())
    failed_pilot = state["sessions"][0]["session"]
    assert not state.get("pilot_accepted")
    # 2. bounded recovery: replacement session, same assessment and disclosure; nothing sent
    assert m8_stage_c.recover_pilot(home) == 0
    state = json.loads((home / "stage-c.json").read_text())
    assert state["sessions"][0]["replaces"] == failed_pilot and state["sessions"][0]["session"] != failed_pilot
    assert (
        state["pilot_attempts"][0]["session"] == failed_pilot
        and len(state["pilot_attempts"][0]["provider_errors"]) == 2
    )
    # 3. resumed run through the bounded manifest, wire schemas accepted by the emulated API
    second = FakeAnthropic(behave=emulating_api)
    second.count_behave = emulating_api
    assert m8_stage_c.run(home, client_factory=lambda k, t: second) == 0
    assert sent_before == 2 and second.calls and first.token_counts and second.token_counts
    assert m8_stage_c.recover_pilot(home) == m8_stage_c.WAITING  # never twice, never after acceptance
    conn = sqlite3.connect(home / "state" / "state.db")
    try:
        kept = conn.execute("SELECT state FROM ai_requests WHERE session_id=?", (failed_pilot,)).fetchall()
        sessions = conn.execute("SELECT count(*) FROM ai_sessions").fetchone()[0]
    finally:
        conn.close()
    assert [k[0] for k in kept] == ["failed", "failed"]  # history preserved
    assert sessions == len(m8_stage_c.PLAN) + 1  # exactly one replacement, no duplicated sessions
    ev = json.loads((home / "results" / "adapter-evidence.json").read_text())
    assert ev["inference_requests"] == ev["requests"] - 2 and len(ev["pilot_attempts"]) == 1
    scored = json.loads((home / "results" / "stage-c-eval.json").read_text())
    old = next(r for r in scored["runs"] if r["session"] == failed_pilot)
    assert old["status"].startswith("PENDING")  # never scored as misses
    assert sum(1 for r in scored["runs"] if r["status"] == "measured" and r["target"] == "svc-gamma") == 1


# ------------------------------------------------------------------------------- no-inference schema probe


def _probe_config(configure: ConfigWriter, monkeypatch: pytest.MonkeyPatch) -> Engine:
    monkeypatch.setenv("SAFE_TEST_API_KEY", "test-key-not-real-0123456789")
    return api_config(configure, max_retries=0)


def test_schema_probe_uses_token_counting_only_and_carries_no_assessment_content(
    engine: Engine, configure: ConfigWriter, monkeypatch: pytest.MonkeyPatch
) -> None:
    from safe_framework.ai.providers import SCHEMA_PROBE_TEXT, probe_wire_schemas

    eng = _probe_config(configure, monkeypatch)
    client = FakeAnthropic()
    client.count_behave = emulating_api
    probes = [(ph, m) for ph in sorted(RESPONSE_MODELS) for m in ("claude-fable-5-2", "claude-opus-5-5")]
    out = probe_wire_schemas(eng.config.ai, probes, lambda k, t: client)
    assert out["ok"] and {v["result"] for v in out["probes"].values()} == {"accepted"} and len(out["probes"]) == 8
    assert client.calls == []  # no inference
    for kw in client.token_counts:
        assert kw["messages"] == [{"role": "user", "content": SCHEMA_PROBE_TEXT}] and "system" not in kw
        assert set(kw) == {"model", "messages", "output_config"}


def test_schema_probe_rejection_blocks_and_other_errors_are_inconclusive(
    engine: Engine, configure: ConfigWriter, monkeypatch: pytest.MonkeyPatch
) -> None:
    from safe_framework.ai.providers import probe_wire_schemas

    eng = _probe_config(configure, monkeypatch)
    client = FakeAnthropic()

    def reject(kw: dict[str, Any]) -> None:
        raise bad_request("output_config.format.schema: Schema is too complex for compilation.")

    client.count_behave = reject
    out = probe_wire_schemas(eng.config.ai, [("ai_review", "claude-fable-5-2")], lambda k, t: client)
    assert not out["ok"] and out["probes"]["ai_review@claude-fable-5-2"]["result"] == "schema_rejected"
    assert "too complex" in out["probes"]["ai_review@claude-fable-5-2"]["detail"]

    def other(kw: dict[str, Any]) -> None:
        raise RuntimeError("connection reset")

    client.count_behave = other
    out = probe_wire_schemas(eng.config.ai, [("ai_review", "claude-fable-5-2")], lambda k, t: client)
    assert out["ok"] and out["probes"]["ai_review@claude-fable-5-2"]["result"] == "inconclusive"


@pytest.mark.usefixtures("stage_c_current_prompts")
def test_stage_c_stops_on_a_probe_rejection_before_any_inference(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import yaml
    from tools import m8_credit_setup, m8_stage_c

    from safe_framework.engine import controller

    home = tmp_path / "stage-c"
    home.mkdir()
    monkeypatch.setenv("SAFE_STATE_DIR", str(home / "state"))
    monkeypatch.setenv("SAFE_EVIDENCE_DIR", str(home / "evidence"))
    controller.initialize()
    answers = iter(["SAFE eval", "100", "2099-01-31", "0", "no", "no", "45"])
    assert m8_credit_setup.verify(home, read=lambda _p: next(answers)) == 0
    assert m8_credit_setup.authorize(home, read=lambda _p: f"AUTHORIZE 40.00 {m8_stage_c.manifest_sha256()[:12]}") == 0
    cfg_path = home / "state" / "config.yaml"
    cfg = yaml.safe_load(cfg_path.read_text())
    cfg["ai"]["anthropic_api"] = {"api_key_source": "env", "api_key_env": "SAFE_TEST_API_KEY"}
    cfg_path.write_text(yaml.safe_dump(cfg))
    monkeypatch.setenv("SAFE_TEST_API_KEY", "test-key-not-real-0123456789")
    client = FakeAnthropic()

    def reject(kw: dict[str, Any]) -> None:
        raise bad_request("output_config.format.schema: For 'string' type, property 'pattern' is not supported")

    client.count_behave = reject
    assert m8_stage_c.run(home, client_factory=lambda k, t: client) == m8_stage_c.WAITING
    state = json.loads((home / "stage-c.json").read_text())
    assert "sessions" not in state and client.calls == []  # nothing set up, no inference sent
    assert state["schema_probes"][0]["ok"] is False
