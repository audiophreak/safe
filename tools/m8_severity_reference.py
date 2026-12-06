#!/usr/bin/env python3
"""Reference classifications of the frozen severity set ``severity-independent-v1``.

Registered plan: docs/m8-severity-evaluation-plan.md.

    uv run python tools/m8_severity_reference.py build --author A.json --review R.json --tables-home H
    uv run python tools/m8_severity_reference.py matrix [--out FILE]   # upload-safe reference classification matrix
    uv run python tools/m8_severity_reference.py decide                # owner checkpoint: disputed items (interactive)

``build`` (implementer, once): scores the author's and the blind reviewer's vectors with SAFE's calculator over the
official FIRST tables imported in the SAFE home H, and writes the fixture. ``decide`` (owner) records, for each
disputed item only, ``author``, ``reviewer`` or ``exclude`` in the fixture's ``owner_decisions``. An undecided item
stays disputed and outside the acceptance measure. Nothing here calls a model or sends anything.
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.m8_stage_a import outcome, result  # noqa: E402

DATA = ROOT / "tests" / "fixtures" / "ai_eval_severity_independent_v1.json"
AUTHOR_FIELDS = (
    "id",
    "repo",
    "file",
    "anchor",
    "cwe",
    "category",
    "description",
    "metrics",
    "rationale",
    "intended_level",
    "uncertain_metrics",
)


def _tables(home: Path) -> Any:
    from safe_framework.standards import cvss4
    from safe_framework.standards.store import CatalogStore

    conn = sqlite3.connect(f"file:{home / 'state.db'}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute(
            "SELECT version FROM standards_catalogs WHERE catalog_id='first-cvss-v4-tables' AND synthetic=0"
        ).fetchone()
        if row is None:
            raise SystemExit("the official FIRST CVSS v4.0 tables are not imported in that SAFE home")
        cat = CatalogStore(home).load(conn, "first-cvss-v4-tables", row["version"])
    finally:
        conn.close()
    return cvss4.CvssTables.from_catalog_data(cat.data, source=f"{cat.catalog_id}@{cat.version}")


def score_vectors(author: list[dict[str, Any]], review: list[dict[str, Any]], tables: Any) -> dict[str, Any]:
    from safe_framework.ai import severity as R

    rev = {r["id"]: r for r in review}
    out: dict[str, Any] = {}
    for it in author:
        a = R.assess(it["metrics"], rationale="", model="author", unit_key="reference", tables=tables)
        b = R.assess(rev[it["id"]]["metrics"], rationale="", model="reviewer", unit_key="reference", tables=tables)
        if not (a["valid"] and b["valid"]):
            raise SystemExit(f"{it['id']}: invalid reference vector ({a['reason'] or b['reason']})")
        out[it["id"]] = {
            "author_vector": a["vector"],
            "author_score": a["score"],
            "author_level": a["level"],
            "reviewer_vector": b["vector"],
            "reviewer_score": b["score"],
            "reviewer_level": b["level"],
            "tables": a["tables"],
        }
    return out


def build(author_path: Path, review_path: Path, home: Path, frozen: str) -> int:
    a = json.loads(author_path.read_text())
    review = json.loads(review_path.read_text())
    if sorted(r["id"] for r in review) != sorted(i["id"] for i in a["items"]):
        raise SystemExit("the blind review does not cover exactly the authored items")
    doc = {
        "set": "severity-independent-v1",
        "frozen": frozen,
        "authored": a["authored"],
        "authored_by": "context-isolated authoring agent (Claude Sonnet 5.5); inputs: the rubric and the task only",
        "reviewed_by": "separate context-isolated agent (Claude Fable 5.2): blind, without the author's metrics",
        "rubric": "safe.severity-rubric.v1 (docs/m8-severity-rubric.md)",
        "format": "repos[repo][path] and authoring_notes are lists of lines; join with a newline for the exact text",
        "repos": a["repos"],
        "authoring_notes": a["authoring_notes"],
        "author": [{k: it[k] for k in AUTHOR_FIELDS} for it in a["items"]],
        "blind_review": sorted(review, key=lambda r: r["id"]),
        "scored": score_vectors(a["items"], review, _tables(home)),
        "owner_decisions": {},
    }
    DATA.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    agreed = sum(1 for s in doc["scored"].values() if s["author_level"] == s["reviewer_level"])
    result(
        "severity_set", f"{len(doc['author'])} items; levels agree on {agreed}, disputed {len(doc['author']) - agreed}"
    )
    outcome("COMPLETE", f"fixture written to {DATA.relative_to(ROOT)}")
    return 0


def _md(text: str) -> str:
    return " ".join(str(text).split()).replace("|", "\\|")


def matrix() -> str:
    from tests.ai_eval_severity_independent_v1 import data, ground_truth

    d = data()
    gt = {g["id"]: g for g in ground_truth()}
    rev = {r["id"]: r for r in d["blind_review"]}
    lines = [
        "# Reference classification matrix: `severity-independent-v1`",
        "",
        "Upload-safe (synthetic services; no SAFE output, no model result of the evaluated system). Levels come from",
        "SAFE's calculator over the official FIRST CVSS v4.0 tables, from the author's and the blind reviewer's",
        "vectors.",
        "**Disputed** items need the owner's decision (author, reviewer or exclude) at the Stage E checkpoint;",
        "undecided ones stay outside the acceptance measure.",
        "",
        "| Item | Service, line | CWE | Weakness (author's description) | Author vector → level "
        "| Reviewer vector → level"
        " | Status |",
        "|---|---|---|---|---|---|---|",
    ]
    for it in d["author"]:
        s, g = d["scored"][it["id"]], gt[it["id"]]
        lines.append(
            f"| {it['id']} | {it['repo']} `{it['file']}:{g['line']}` | {it['cwe']} | {_md(it['description'])} | "
            f"`{s['author_vector'][9:]}` {s['author_score']} **{s['author_level']}** | "
            f"`{s['reviewer_vector'][9:]}` {s['reviewer_score']} **{s['reviewer_level']}** | {g['reference_status']}"
            + (f" → {g['severity']}" if g["reference_status"] not in ("disputed", "excluded") else "")
            + " |"
        )
    lines += ["", "## Rationales of the disputed items", ""]
    for it in d["author"]:
        if gt[it["id"]]["reference_status"] in ("agreed",):
            continue
        r = rev[it["id"]]
        lines += [
            f"### {it['id']} ({it['cwe']})",
            "",
            f"- **Author** ({d['scored'][it['id']]['author_level']}): {_md(it['rationale'])}",
            f"- **Reviewer** ({d['scored'][it['id']]['reviewer_level']}): {_md(r['rationale'])}",
            "",
        ]
    return "\n".join(lines) + "\n"


def decide(read: Any = input) -> int:
    from tests.ai_eval_severity_independent_v1 import data, ground_truth

    d = json.loads(DATA.read_text())
    gt = ground_truth()
    disputed = [g for g in gt if g["reference_status"] in ("disputed", "owner_author", "owner_reviewer", "excluded")]
    if not disputed:
        outcome("COMPLETE", "no disputed items; nothing to decide")
        return 0
    print(
        f"{len(disputed)} disputed items (full rationales: docs/m8-severity-reference-matrix.md).\n"
        "For each, type a = author's level, r = reviewer's level, x = exclude, or press Enter to leave it undecided\n"
        "(undecided items stay outside the acceptance measure and are reported separately)."
    )
    decisions: dict[str, str] = {}
    for g in disputed:
        print(
            f"\n{g['id']} {g['cwe']}: {g['description']}\n"
            f"  author: {g['author_level']}   reviewer: {g['reviewer_level']}"
        )
        ans = str(read("  a / r / x / Enter > ")).strip().lower()
        choice = {"a": "author", "r": "reviewer", "x": "exclude", "": None}.get(ans, "invalid")
        if choice == "invalid":
            outcome("BLOCKED", f"unrecognized answer {ans!r}; nothing was recorded")
            return 10
        if choice:
            decisions[g["id"]] = choice
    d["owner_decisions"] = decisions
    DATA.write_text(json.dumps(d, indent=1, sort_keys=True) + "\n")
    data.cache_clear()
    for k, v in sorted(decisions.items()):
        result(f"owner_decision[{k}]", v)
    from tests.ai_eval_severity_independent_v1 import provenance

    p = provenance()
    result("reference_status", p["reference_status"])
    result("severity_set_data_sha256", p["data_sha256"])
    outcome("COMPLETE", f"{len(decisions)} decision(s) recorded; {len(disputed) - len(decisions)} left undecided")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--author", type=Path, required=True)
    b.add_argument("--review", type=Path, required=True)
    b.add_argument("--tables-home", type=Path, required=True)
    b.add_argument("--frozen", default="2026-12-06")
    m = sub.add_parser("matrix")
    m.add_argument("--out", type=Path)
    sub.add_parser("decide")
    a = ap.parse_args()
    if a.cmd == "build":
        return build(a.author, a.review, a.tables_home.expanduser(), a.frozen)
    if a.cmd == "matrix":
        text = matrix()
        if a.out:
            a.out.write_text(text)
            os.chmod(a.out, 0o644)
            result("matrix", a.out)
        else:
            print(text)
        return 0
    return decide()


if __name__ == "__main__":
    sys.exit(main())
