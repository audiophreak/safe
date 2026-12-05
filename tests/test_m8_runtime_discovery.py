"""M8 runtime discovery and name-independent candidate selection (no Docker): what the application describes is
read safely, provenance is kept, and only self-verifying probes are spread across every endpoint."""

from __future__ import annotations

import json

import pytest
from pydantic import ValidationError

from safe_framework.dynamic.operations import discover_endpoints
from safe_framework.dynamic.providers import SyntheticProvider
from safe_framework.runtime.spec import RuntimeSpec, ServiceSpec, matches_protected

OPENAPI = {
    "openapi": "3.1.0",
    "security": [],
    "paths": {
        "/api/items/{itemId}": {"get": {"security": [{"bearer": []}]}},
        "/api/search": {"get": {"parameters": [{"name": "text", "in": "query"}]}},
        "/api/hook": {
            "get": {"parameters": [{"name": "cb", "in": "query", "schema": {"type": "string", "format": "uri"}}]}
        },
        "/api/upload": {"post": {}},
        "https://evil.example/x": {"get": {}},
        "/../etc": {"get": {}},
    },
}


def test_openapi_discovery_reads_paths_parameters_and_security() -> None:
    found = {e["path"]: e for e in discover_endpoints(json.dumps(OPENAPI).encode(), "application/json")}
    assert set(found) == {"/api/items/1", "/api/search", "/api/hook"}  # GET only; no foreign or traversal paths
    assert found["/api/items/1"]["protected"] is True and found["/api/search"]["protected"] is False
    assert found["/api/search"]["params"] == ["text"] and found["/api/hook"]["url_params"] == ["cb"]
    assert all(e["sources"] == ["openapi"] for e in found.values())


def test_html_discovery_keeps_same_origin_links_only() -> None:
    page = (
        b'<a href="/a?x=1">a</a> <a href="https://other.example/b">b</a> <a href="//cdn.example/c">c</a>'
        b'<form action="/b?next=https://x.example/"></form><img src="/../secret"><a href="/c#frag">c</a>'
    )
    found = {e["path"]: e for e in discover_endpoints(page, "text/html; charset=utf-8")}
    assert set(found) == {"/a", "/b", "/c"}
    assert found["/a"]["params"] == ["x"] and found["/b"]["url_params"] == ["next"]
    assert discover_endpoints(b"not json", "application/json") == []


def test_protected_declarations_are_paths_or_prefixes_only() -> None:
    assert matches_protected("/staff/roster", ("/staff/*",)) and not matches_protected("/staff", ("/staff/*",))
    base = {"name": "x", "target_service": ServiceSpec(name="app", alias="webapp")}
    RuntimeSpec.model_validate({**base, "protected_endpoints": ["/staff/*", "/ops/console"]})
    for bad in ("/staff?x=1", "staff", "/a/../b/*", "/*/x"):
        with pytest.raises(ValidationError):
            RuntimeSpec.model_validate({**base, "protected_endpoints": [bad]})


def test_candidate_selection_is_name_independent_and_never_guesses_authentication() -> None:
    ctx = {
        "endpoints": ["/"],
        "endpoint_meta": {
            "/catalog": {"params": ["term"], "url_params": [], "protected": None, "sources": ["discovered:link"]},
            "/import": {"params": ["source"], "url_params": ["source"], "protected": None, "sources": ["operator"]},
            "/manage/users": {"params": [], "url_params": [], "protected": True, "sources": ["declared:protected"]},
            "/public/page": {"params": [], "url_params": [], "protected": None, "sources": ["discovered:link"]},
            "/api/invoices/1": {"params": [], "url_params": [], "protected": True, "sources": ["discovered:openapi"]},
        },
        "identities": ["alice", "bob"],
        "health_path": "/health",
        "observations": {},
    }
    props = json.loads(SyntheticProvider().propose(ctx))["proposals"]
    got = {(p["operation"], json.dumps(p["parameters"], sort_keys=True)) for p in props}
    ops = {o for o, _ in got}
    assert ("probe.reflection", json.dumps({"param": "term", "path": "/catalog"}, sort_keys=True)) in got
    assert ("probe.ssrf_egress", json.dumps({"param": "source", "path": "/import"}, sort_keys=True)) in got
    assert not any(o == "probe.ssrf_egress" and "/catalog" in p for o, p in got)  # not URL-valued: no SSRF probe
    unauth = {json.loads(p)["path"] for o, p in got if o == "check.unauthenticated_access"}
    assert unauth == {"/manage/users", "/api/invoices/1"}  # never /public/page: authentication is not guessed
    idor = [json.loads(p) for o, p in got if o == "probe.access_control"]
    assert idor == [
        {"identity": "alice", "other_id": "2", "other_identity": "bob", "own_id": "1", "path_prefix": "/api/invoices/"}
    ]
    assert "check.information_disclosure" in ops
    assert len(props) == len(got)  # no duplicate proposals


def test_large_applications_are_proposed_in_bounded_rounds() -> None:
    """More candidates than one round allows: 50 per round, highest priority first, the rest in later rounds."""
    from safe_framework.dynamic.providers import MAX_PROPOSALS_PER_ROUND, parse_proposals

    meta = {
        f"/r{i}": {"params": ["a", "b"], "url_params": [], "protected": i % 10 == 0, "sources": ["operator"]}
        for i in range(60)
    }
    ctx = {"endpoints": ["/"], "endpoint_meta": meta, "identities": ["alice", "bob"], "observations": {}}
    first = parse_proposals(SyntheticProvider().propose(ctx))  # validates against the schema (<= 50, ids H1..H50)
    assert len(first.proposals) == MAX_PROPOSALS_PER_ROUND
    assert sum(p.operation == "check.unauthenticated_access" for p in first.proposals) == 6  # declared checks first
    done = [f"{p.operation}:{json.dumps(p.parameters, sort_keys=True)}" for p in first.proposals]
    second = parse_proposals(SyntheticProvider().propose({**ctx, "done": done}))
    assert len(second.proposals) == MAX_PROPOSALS_PER_ROUND and not {
        f"{p.operation}:{json.dumps(p.parameters, sort_keys=True)}" for p in second.proposals
    } & set(done)


def test_declared_url_parameters_are_interface_facts_with_safe_paths() -> None:
    from pydantic import ValidationError

    from tests.m5_fixtures import runtime_spec

    assert runtime_spec(url_parameters=("/fetch-doc?loc", "/a/b?src")).url_parameters == ("/fetch-doc?loc", "/a/b?src")
    for bad in ("/../etc?x", "/a/./b?x", "/a?", "fetch?x", "/a?b c", "/a/*?x", "/a?x&y"):
        with pytest.raises(ValidationError):
            runtime_spec(url_parameters=(bad,))
