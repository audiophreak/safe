"""M11 C3 — AI finding identities across runs (AC-M11-11) and deployment-context severity (AC-M11-12). Offline."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from safe_framework.ai import normalize as N

FIXTURE = Path(__file__).parent / "fixtures" / "m8_svc_beta_ai_runs.json"


def _f(path: str, lo: int, hi: int, cwe: list[str] | None = None, category: str = "", fid: str = "x") -> dict[str, Any]:
    return {"id": fid, "path": path, "start_line": lo, "end_line": hi, "cwe": cwe or [], "category": category}


# ------------------------------------------------------------------------------------------- normalization


def test_family_is_label_tolerant_and_order_independent() -> None:
    assert N.family(["CWE-89"]) == N.family(["CWE-943"]) == "sql-injection"
    assert N.family(["CWE-78", "CWE-20"]) == N.family(["cwe-20", "78"])  # deterministic choice among families
    assert N.family(["CWE-99999"]) == "cwe-99999"
    assert N.family([], "Path Traversal") == "path-traversal"
    assert N.family([], None) == "unclassified"


def test_within_run_duplicates_merge_and_distinct_weaknesses_do_not() -> None:
    run = [
        _f("a.py", 10, 12, ["CWE-89"], fid="1"),
        _f("a.py", 18, 19, ["CWE-943"], fid="2"),  # same family within 10 lines: the model split one weakness
        _f("a.py", 40, 41, ["CWE-89"], fid="3"),  # same family, far away: another finding
        _f("a.py", 11, 11, ["CWE-79"], fid="4"),  # other family at the same place: another finding
        _f("b.py", 10, 12, ["CWE-89"], fid="5"),
    ]
    norm = N.normalize(run)
    assert len(norm) == 4
    merged = next(n for n in norm if n.members == ["1", "2"])
    assert (merged.start_line, merged.end_line) == (10, 19)


def test_cross_run_matching_is_one_to_one_with_tolerance() -> None:
    a = N.normalize([_f("a.py", 10, 12, ["CWE-89"]), _f("a.py", 100, 100, ["CWE-22"])])
    b = N.normalize([_f("a.py", 15, 16, ["CWE-564"]), _f("a.py", 130, 130, ["CWE-22"]), _f("c.py", 1, 1, ["CWE-22"])])
    m = N.match(a, b)
    assert [(a[i].family, b[j].start_line) for i, j, _ in m] == [("sql-injection", 15)]  # 30 lines apart: no match
    assert N.jaccard(a, b) == 1 / 4
    assert N.jaccard([], []) is None
    key = N.identity_key("a.py", "sql-injection", 10)
    assert key.startswith("AIK-") and key == N.identity_key("a.py", "sql-injection", 10)


def test_diff_sessions_reports_matched_and_unmatched_with_the_caveat() -> None:
    d = N.diff_sessions([_f("a.py", 1, 2, ["CWE-89"], fid="A1")], [_f("a.py", 3, 3, ["CWE-89"], fid="B1")])
    assert len(d["matched"]) == 1 and d["only_in_a"] == d["only_in_b"] == []
    assert "not evidence of a fix" in d["note"]


# ------------------------------------------------------------------------------------------- AC-M11-11 measurement

SUPPORTED = ("source_supported", "model_corroborated")
#: the registered measurement's result, computed once after the registration commit (61b22ac); see the plan §9
RECORDED_RESULT: dict[str, Any] | None = {"mean_jaccard": 0.895, "pairs": [0.846, 0.923, 0.917]}


def measure() -> dict[str, Any]:
    data = json.loads(FIXTURE.read_text())["runs"]
    assert len(data) == 3 and {r["depth"] for r in data} == {"deep"}
    assert len({r["review_model"] for r in data}) == 1
    runs = [[f for f in r["findings"] if f["status"] in SUPPORTED] for r in data]
    return N.compare_runs(runs)


def test_registered_measurement_is_reproducible() -> None:
    res = measure()
    assert len(res["pairs"]) == 3
    if RECORDED_RESULT is not None:
        assert res["mean_jaccard"] == RECORDED_RESULT["mean_jaccard"]
        assert [p["jaccard"] for p in res["pairs"]] == RECORDED_RESULT["pairs"]


# ------------------------------------------------------------------------------------------- AC-M11-12 context

from safe_framework.policy.context import (  # noqa: E402
    DeploymentContext,
    adjust_metrics,
    contextual_scanner_severity,
)

NETWORK_CRITICAL = {
    "AV": "N",
    "AC": "L",
    "AT": "N",
    "PR": "N",
    "UI": "N",
    "VC": "H",
    "VI": "H",
    "VA": "H",
    "SC": "N",
    "SI": "N",
    "SA": "N",
}


def test_unspecified_context_changes_nothing() -> None:
    out, notes = adjust_metrics(NETWORK_CRITICAL, DeploymentContext())
    assert out == NETWORK_CRITICAL and notes == []
    assert contextual_scanner_severity("high", {"xss"}, DeploymentContext()) == ("high", None)


def test_each_context_dimension_has_its_documented_effect() -> None:
    out, notes = adjust_metrics(NETWORK_CRITICAL, DeploymentContext(exposure="local_only"))
    assert out["AV"] == "L" and len(notes) == 1
    out, _ = adjust_metrics(NETWORK_CRITICAL, DeploymentContext(exposure="adjacent"))
    assert out["AV"] == "A"
    out, _ = adjust_metrics({**NETWORK_CRITICAL, "AV": "P"}, DeploymentContext(exposure="internet"))
    assert out["AV"] == "P"  # never raised
    out, notes = adjust_metrics(NETWORK_CRITICAL, DeploymentContext(authentication="required"))
    assert out["PR"] == "L" and "PR N→L" in notes[0]
    out, _ = adjust_metrics({**NETWORK_CRITICAL, "PR": "H"}, DeploymentContext(authentication="required"))
    assert out["PR"] == "H"
    out, notes = adjust_metrics(NETWORK_CRITICAL, DeploymentContext(data_sensitivity="public"))
    assert out["VC"] == "L" and "VC H→L" in notes[0]
    for d in ("internal", "confidential", "regulated"):
        assert adjust_metrics(NETWORK_CRITICAL, DeploymentContext(data_sensitivity=d))[0] == NETWORK_CRITICAL  # type: ignore[arg-type]
    local = DeploymentContext(exposure="local_only")
    assert contextual_scanner_severity("high", {"xss"}, local)[0] == "medium"
    assert contextual_scanner_severity("low", {"xss"}, local)[0] == "low"  # never below low by this rule
    assert contextual_scanner_severity("high", {"sql-injection"}, local)[0] == "high"


def test_context_lowers_the_rubric_severity_deterministically() -> None:
    from safe_framework.ai import severity as rubric
    from safe_framework.standards import cvss4

    tables = _tables()
    if tables is None:
        import pytest

        pytest.skip("official FIRST CVSS v4.0 tables not provided (SAFE_OFFICIAL_ARTIFACTS): NOT validated")
    base = rubric.assess(NETWORK_CRITICAL, rationale="r", model="m", unit_key="u", tables=tables)
    ctx = rubric.assess(
        NETWORK_CRITICAL,
        rationale="r",
        model="m",
        unit_key="u",
        tables=tables,
        context=DeploymentContext(exposure="local_only", authentication="required"),
    )
    assert base["valid"] and ctx["valid"]
    assert ctx["metrics_as_answered"] == NETWORK_CRITICAL and ctx["metrics"]["AV"] == "L"
    assert cvss4.PREFIX in ctx["vector"] and "AV:L" in ctx["vector"] and "PR:L" in ctx["vector"]
    order = ("info", "low", "medium", "high", "critical")
    assert order.index(ctx["level"]) <= order.index(base["level"])
    assert ctx["context_adjustments"] and ctx["context"]["exposure"] == "local_only"


def _tables() -> Any:
    """Official FIRST tables from SAFE_OFFICIAL_ARTIFACTS (as the M3 differential test); None when not provided."""
    import hashlib
    import os

    from safe_framework.standards import cvss4
    from safe_framework.standards.descriptors import get_descriptor
    from safe_framework.standards.models import composite_sha256
    from safe_framework.standards.parsers import parse

    root = os.environ.get("SAFE_OFFICIAL_ARTIFACTS")
    if not root:
        return None
    d = get_descriptor("first-cvss-v4-tables")
    parts = {c.name: (Path(root) / c.name).read_bytes() for c in d.components}
    hashes = [(n, hashlib.sha256(b).hexdigest()) for n, b in parts.items()]
    bundle = b"".join(f"/* SAFE component {n} sha256={sh} */\n".encode() + parts[n] + b"\n" for n, sh in hashes)
    cat = parse(d, bundle, composite_sha256(hashes))
    return cvss4.CvssTables.from_catalog_data(cat.data, source=f"{d.catalog_id}@{d.version}")


def test_list_ai_findings_reads_preserved_pre_v9_stores() -> None:
    """Evaluation tools open preserved M8 stores read-only, without migrating them (no identity_key)."""
    import sqlite3

    from safe_framework.ai.findings import list_ai_findings
    from safe_framework.store.migrations import MIGRATIONS, migrate

    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    v8 = tuple(m for m in MIGRATIONS if m.version <= 8)
    migrate(conn, backups_dir=None, migrations=v8)
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(ai_findings)")}
    assert "identity_key" not in cols
    json_cols = {"observations_json": "[]", "cwe_json": "[]", "cwe_claimed_json": "[]", "requirements_json": "{}"}
    info = list(conn.execute("PRAGMA table_info(ai_findings)"))
    values = {
        r["name"]: json_cols.get(
            r["name"],
            "{}" if r["name"].endswith("_json") else 0 if "INT" in (r["type"] or "").upper() else "x",
        )
        for r in info
        if r["notnull"] and r["dflt_value"] is None
    }
    values.update({"session_id": "s1", "proposed_severity": "medium", "status": "ai_suspected", "simulated": 1})
    values.update({k: v for k, v in json_cols.items() if k in cols})
    # column names come from this test's own migrated schema (PRAGMA table_info), never from input
    conn.execute(
        f"INSERT INTO ai_findings ({','.join(values)}) VALUES ({','.join('?' * len(values))})",  # noqa: S608
        tuple(values.values()),
    )
    rows = list_ai_findings(conn, "s1")
    conn.close()
    assert len(rows) == 1 and rows[0]["identity_key"] is None
