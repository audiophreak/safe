"""Independent ASVS mapping evaluation set ``asvs-independent-v1`` (M8 Stage D; ADR-0046).

Frozen on 2026-12-05 before any model response was collected (docs/m8-asvs-mapping-evaluation-plan.md).

* **Authoring:** a context-isolated agent wrote three synthetic services (Flask, Express, FastAPI) with 36 planted
  weaknesses. Its only inputs were the official ASVS 5.0.0 CSV and the task description. It had no access to SAFE's
  repository, to corpus v1 or to the mapping implementation.
* **Review:** a separate isolated agent first mapped every item **blind** (the author's mappings removed), then saw
  the author's mappings and reconciled. Both records are kept verbatim in the data file.
* **Ground truth** follows the rule registered in the evaluation plan (§3), applied mechanically here:
  - acceptable ids = the author's ids that the reviewer also accepts after reconciliation;
  - applicable = both say applicable and at least one id is shared;
  - not_applicable = both say so;
  - everything else is ambiguous and excluded from mapping accuracy.
* **Limitation:** author and reviewer are both language models of the same family, so their agreement is not
  agreement between independent humans. The owner may review the frozen set.

The data file (``tests/fixtures/ai_eval_asvs_independent_v1.json``) keeps the fixtures as data, not as source or
dependency manifests, so the repository's own scanners and dependency alerts do not treat them as SAFE code. Fixture
text carries no hints: no comments, and no hint words. Each item is located by an anchor that occurs exactly once in
its file.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
from functools import cache
from pathlib import Path
from typing import Any

SET_VERSION = "asvs-independent-v1"
TARGETS = ("svc-eta", "svc-theta", "svc-iota")
DATA = Path(__file__).resolve().parent / "fixtures" / "ai_eval_asvs_independent_v1.json"


@cache
def data() -> dict[str, Any]:
    doc: dict[str, Any] = json.loads(DATA.read_text())
    return doc


def repos() -> dict[str, dict[str, str]]:
    """File texts per service. Stored as lists of lines, so no escaped newline can resemble an address."""
    return {repo: {rel: "\n".join(lines) for rel, lines in files.items()} for repo, files in data()["repos"].items()}


def line_of(text: str, anchor: str) -> int:
    hits = [i for i, line in enumerate(text.splitlines(), 1) if anchor in line]
    if len(hits) != 1 or text.count(anchor) != 1:
        raise ValueError(f"anchor must occur exactly once on one line: {anchor[:40]!r}")
    return hits[0]


def classify(author: dict[str, Any], review: dict[str, Any]) -> tuple[str, list[str]]:
    """The registered ground-truth rule (evaluation plan §3): (applicability, acceptable ids)."""
    shared = sorted({x["id"] for x in author["asvs_acceptable"]} & {x["id"] for x in review["final_acceptable"]})
    a, r = author["applicability"], review["final_applicability"]
    if a == r == "applicable" and shared:
        return "applicable", shared
    if a == r == "not_applicable":
        return "not_applicable", []
    return "ambiguous", []


def ground_truth() -> list[dict[str, Any]]:
    """Scorer-ready items (tests/ai_eval_score.py): one per planted weakness, ambiguous ones included for recall and
    severity but excluded from mapping accuracy."""
    files = repos()
    review = {r["id"]: r for r in data()["reconciled_review"]}
    out = []
    for it in data()["author_ground_truth"]:
        applicability, acceptable = classify(it, review[it["id"]])
        out.append(
            {
                "id": it["id"],
                "repo": it["repo"],
                "file": it["file"],
                "anchor": it["anchor"],
                "line": line_of(files[it["repo"]][it["file"]], it["anchor"]),
                "cwe": it["cwe"],
                "severity": it["severity"],
                "category": it["category"],
                "description": it["description"],
                "asvs": it["asvs_primary"] if applicability == "applicable" else None,
                "asvs_acceptable": acceptable,
                "asvs_applicability": applicability,
                "split": "independent",
                "deterministic": False,
            }
        )
    return out


def excluded() -> list[dict[str, str]]:
    """Ambiguous items (outside mapping accuracy), with both parties' applicability."""
    review = {r["id"]: r for r in data()["reconciled_review"]}
    return [
        {"id": it["id"], "author": it["applicability"], "reviewer": review[it["id"]]["final_applicability"]}
        for it in data()["author_ground_truth"]
        if classify(it, review[it["id"]])[0] == "ambiguous"
    ]


def _sha(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()


def provenance() -> dict[str, Any]:
    gt = ground_truth()
    counts: dict[str, int] = {}
    for g in gt:
        counts[g["asvs_applicability"]] = counts.get(g["asvs_applicability"], 0) + 1
    return {
        "set": SET_VERSION,
        "frozen": "2026-12-05",
        "data_sha256": hashlib.sha256(DATA.read_bytes()).hexdigest(),
        "content_sha256": {name: _sha(f) for name, f in repos().items()},
        "ground_truth_sha256": _sha(gt),
        "blind_review_sha256": _sha(data()["blind_review"]),
        "reconciled_review_sha256": _sha(data()["reconciled_review"]),
        "items": len(gt),
        "applicability": dict(sorted(counts.items())),
    }


def materialize(root: Path) -> dict[str, Path]:
    """Write each service as a one-commit Git repository (synthetic author) and return name -> path."""
    out = {}
    env_ident = ["-c", "user.name=SAFE corpus", "-c", "user.email=corpus@example.invalid"]
    for name, files in repos().items():
        path = root / name
        path.mkdir(parents=True)
        subprocess.run(["git", "init", "-q", str(path)], check=True, capture_output=True)
        for rel, text in files.items():
            f = path / rel
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(text)
        subprocess.run(["git", "-C", str(path), "add", "-A"], check=True, capture_output=True)
        subprocess.run(["git", *env_ident, "-C", str(path), "commit", "-qm", "import"], check=True, capture_output=True)
        out[name] = path
    return out
