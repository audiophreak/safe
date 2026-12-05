"""Proposal providers for the adaptive loop. **Only deterministic synthetic providers exist in M5.**

A provider sees a redacted summary of runtime observations. It returns hypotheses and proposals
(operation name + parameters), and later an interpretation of the results. Everything it returns is
untrusted data:

* validated against strict schemas;
* every proposal re-checked by the policy engine;
* interpretations stored as narrative only.

Real models stay disabled (owner decisions D3/D5). The synthetic provider demonstrates the
workflow; it says nothing about real-model effectiveness.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError

from safe_framework.errors import ValidationFailed

MAX_PROVIDER_BYTES = 256 * 1024
MAX_PROPOSALS_PER_ROUND = 50  # equals ProposalSet's bound; the synthetic provider never exceeds it
Text = Annotated[str, StringConstraints(min_length=1, max_length=1000)]
OpName = Annotated[str, StringConstraints(min_length=1, max_length=64, pattern=r"^[a-z][a-z0-9_.-]*$")]


class _S(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Hypothesis(_S):
    id: Annotated[str, StringConstraints(pattern=r"^H[0-9]{1,3}$")]
    statement: Text
    finding_class: Annotated[str, StringConstraints(pattern=r"^[a-z_]{1,64}$")]


class Proposal(_S):
    hypothesis: Annotated[str, StringConstraints(pattern=r"^H[0-9]{1,3}$")]
    operation: OpName
    parameters: dict[str, Any] = Field(default_factory=dict)
    rationale: Text


class ProposalSet(_S):
    schema_id: Literal["safe.dynamic.proposals.v1"] = Field(alias="schema")
    hypotheses: list[Hypothesis] = Field(default_factory=list, max_length=50)
    proposals: list[Proposal] = Field(default_factory=list, max_length=50)
    refusal: bool = False


class Interpretation(_S):
    schema_id: Literal["safe.dynamic.interpretation.v1"] = Field(alias="schema")
    notes: list[Text] = Field(default_factory=list, max_length=50)


def parse_proposals(raw: str) -> ProposalSet:
    if len(raw.encode()) > MAX_PROVIDER_BYTES:
        raise ValidationFailed("provider output too large")
    try:
        return ProposalSet.model_validate(json.loads(raw))
    except (json.JSONDecodeError, ValidationError) as exc:
        raise ValidationFailed(
            f"provider output does not match safe.dynamic.proposals.v1 ({exc.__class__.__name__})"
        ) from exc


def parse_interpretation(raw: str) -> Interpretation:
    try:
        return Interpretation.model_validate(json.loads(raw))
    except (json.JSONDecodeError, ValidationError) as exc:
        raise ValidationFailed("provider interpretation does not match safe.dynamic.interpretation.v1") from exc


class SyntheticProvider:
    """Deterministic stand-in for a reasoning model (labelled simulated)."""

    provider_id = "synthetic"
    model = "fake-deterministic-1"
    simulated = True

    def propose(self, context: dict[str, Any]) -> str:
        endpoints: list[str] = context.get("endpoints", [])
        observed: dict[str, Any] = context.get("observations", {})
        done = set(context.get("done", []))
        hyps: list[dict[str, Any]] = []
        props: list[dict[str, Any]] = []

        seen: set[str] = set()

        def add(fc: str, stmt: str, op: str, params: dict[str, Any]) -> None:
            key = f"{op}:{json.dumps(params, sort_keys=True)}"
            if key in done or key in seen:
                return
            seen.add(key)
            hid = f"H{len(hyps) + 1}"
            hyps.append({"id": hid, "statement": stmt, "finding_class": fc})
            props.append(
                {"hypothesis": hid, "operation": op, "parameters": params, "rationale": f"synthetic heuristic for {fc}"}
            )

        for ep in endpoints:
            path, _, query = ep.partition("?")
            param = query.split("=", 1)[0] if query else ""
            st = (observed.get(ep) or {}).get("status")
            if path in ("/admin",) or path.startswith("/admin"):
                add(
                    "missing_authentication",
                    f"{path} may be served without authentication",
                    "check.unauthenticated_access",
                    {"path": path},
                )
            if path.startswith("/debug"):
                add(
                    "information_disclosure",
                    f"{path} may disclose secrets",
                    "check.information_disclosure",
                    {"path": path},
                )
            if param in ("q", "query", "search"):
                add(
                    "reflected_xss",
                    f"{path}?{param} may reflect input",
                    "probe.reflection",
                    {"path": path, "param": param},
                )
                if (context.get("tools") or {}).get("browser"):
                    add(
                        "reflected_xss",
                        f"{path}?{param} may execute injected script in a browser",
                        "browser.dom_xss",
                        {"path": path, "param": param},
                    )
            if param in ("next", "redirect", "return"):
                add(
                    "open_redirect",
                    f"{path}?{param} may redirect anywhere",
                    "probe.open_redirect",
                    {"path": path, "param": param},
                )
            if param == "url":
                add(
                    "server_side_request_forgery",
                    f"{path}?url may fetch server-side",
                    "probe.ssrf_egress",
                    {"path": path, "param": param},
                )
            if path.startswith("/api/notes/") and st in (200, 401):
                add(
                    "insecure_direct_object_reference",
                    "notes may be readable across identities",
                    "probe.access_control",
                    {
                        "path_prefix": "/api/notes/",
                        "own_id": "1",
                        "other_id": "2",
                        "identity": "alice",
                        "other_identity": "bob",
                    },
                )
        # M8: name-independent candidate selection over every known endpoint (operator-listed or discovered from the
        # application), with its provenance. Each confirming check is self-verifying (an unescaped marker, a redirect
        # to a SAFE marker host, a canary fetch, a disposable credential in the body), so probing every parameter
        # cannot confirm a safe endpoint. The SSRF probe, whose *suspicion* is weaker, runs only on parameters the
        # interface marks as URL-valued (an example URL in a link, or an OpenAPI uri/url format). "Requires
        # authentication" is never guessed: only an OpenAPI security requirement or an operator declaration makes the
        # unauthenticated-access check apply.
        meta: dict[str, dict[str, Any]] = context.get("endpoint_meta") or {}
        ids: list[str] = list(context.get("identities") or [])
        health = context.get("health_path") or "/health"
        for path in sorted(meta):
            m = meta[path]
            via = ", ".join(m.get("sources") or []) or "unknown"
            for prm in m.get("params") or []:
                add(
                    "reflected_xss",
                    f"{path}?{prm} may reflect input ({via})",
                    "probe.reflection",
                    {"path": path, "param": prm},
                )
                add(
                    "open_redirect",
                    f"{path}?{prm} may redirect anywhere ({via})",
                    "probe.open_redirect",
                    {"path": path, "param": prm},
                )
            for prm in m.get("url_params") or []:  # parameters the interface describes as URL-valued
                add(
                    "server_side_request_forgery",
                    f"{path}?{prm} takes a URL and may fetch it server-side ({via})",
                    "probe.ssrf_egress",
                    {"path": path, "param": prm},
                )
            if path not in ("/", health):
                add(
                    "information_disclosure",
                    f"{path} may disclose credentials ({via})",
                    "check.information_disclosure",
                    {"path": path},
                )
            if m.get("protected"):
                add(
                    "missing_authentication",
                    f"{path} requires authentication ({via})",
                    "check.unauthenticated_access",
                    {"path": path},
                )
            head, _, last = path.rstrip("/").rpartition("/")
            st = (observed.get(path) or {}).get("status")
            if len(ids) >= 2 and last.isdigit() and (m.get("protected") or st in (401, 403)):
                # SAFE's synthetic data convention: identity i owns record i (ids are consecutive)
                add(
                    "insecure_direct_object_reference",
                    f"{head}/{{id}} may be readable across identities ({via})",
                    "probe.access_control",
                    {
                        "path_prefix": f"{head}/",
                        "own_id": last,
                        "other_id": str(int(last) + 1),
                        "identity": ids[0],
                        "other_identity": ids[1],
                    },
                )
        for s in context.get("suspected", []):
            if s.get("validation") and s.get("parameters") is not None:
                add(
                    s["finding_class"],
                    f"validate {s['finding_class']} at {s['location']}",
                    s["validation"],
                    s["parameters"],
                )
        # At most MAX_PROPOSALS_PER_ROUND per round (the proposal schema's bound): before M8 an oversized round was
        # rejected whole. Order: validations of suspected findings, then checks where a requirement is declared or
        # documented, then parameter probes, then the rest; anything left is proposed in the next round.
        rank = {
            "validate.": 0,
            "check.unauthenticated_access": 1,
            "probe.access_control": 1,
            "probe.ssrf_egress": 2,
            "probe.reflection": 3,
            "probe.open_redirect": 3,
            "browser.dom_xss": 3,
            "check.information_disclosure": 4,
        }

        def prio(i: int) -> tuple[int, int]:
            op = props[i]["operation"]
            return next((v for k, v in rank.items() if op.startswith(k)), 5), i

        keep = sorted(sorted(range(len(props)), key=prio)[:MAX_PROPOSALS_PER_ROUND])
        props = [props[i] for i in keep]
        by_id = {h["id"]: h for h in hyps}
        renum = {p["hypothesis"]: f"H{n}" for n, p in enumerate(props, 1)}  # ids stay within H1..H50
        hyps = [{**by_id[old], "id": new} for old, new in renum.items()]
        props = [{**p, "hypothesis": renum[p["hypothesis"]]} for p in props]
        return json.dumps({"schema": "safe.dynamic.proposals.v1", "hypotheses": hyps, "proposals": props})

    def interpret(self, results: dict[str, Any]) -> str:
        notes = [f"{r['operation']}: assertion {r.get('assertion')}" for r in results.get("results", [])][:50]
        return json.dumps({"schema": "safe.dynamic.interpretation.v1", "notes": notes or ["no results to interpret"]})


class ScriptedProvider(SyntheticProvider):
    """Test provider: returns fixed raw outputs per round (malicious, malformed, contradictory …)."""

    def __init__(self, rounds: list[str], interpret: Callable[[dict[str, Any]], str] | None = None):
        self.rounds = list(rounds)
        self._interpret = interpret

    def propose(self, context: dict[str, Any]) -> str:
        return (
            self.rounds.pop(0)
            if self.rounds
            else json.dumps({"schema": "safe.dynamic.proposals.v1", "hypotheses": [], "proposals": []})
        )

    def interpret(self, results: dict[str, Any]) -> str:
        return self._interpret(results) if self._interpret else super().interpret(results)
