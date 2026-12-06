"""Independent severity evaluation set ``severity-independent-v1`` (M8 severity calibration; ADR-0047).

Registered plan: docs/m8-severity-evaluation-plan.md. The rubric (docs/m8-severity-rubric.md), prompt
``safe.challenge.v3`` and the implementation were committed before this set was read.

* **Authoring:** a context-isolated agent (Claude Sonnet 5.5) wrote two synthetic services with 34 planted weaknesses
  and recorded, per item, the eleven CVSS v4.0 base metrics and a rationale. Its only inputs were the rubric and a task
  description: no SAFE repository, corpus, earlier set, prompt or result.
* **Blind review:** a separate isolated agent of a different model (Claude Fable 5.2) assessed every item from the
  code, the item location and description, and the rubric, without the author's metrics.
* **Reference levels:** SAFE's calculator scored both vectors with the official FIRST tables. The scores are stored
  in the data file and re-verified by a test when the official artifacts are available.
  - Items whose two levels agree are references.
  - Disputed items take the owner's checkpoint decision (``owner_decisions``: ``author``, ``reviewer`` or
    ``exclude``). Undecided disputed items are excluded from the acceptance measure and reported separately.
* **Limitation:** author and reviewer are language models of one vendor (no cross-vendor mechanism is authorized).

As with ``asvs-independent-v1``, the services are stored as data (lists of lines), so the repository's own scanners
and dependency alerts never treat them as SAFE code. Each item is located by an anchor that occurs exactly once in its
file.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
from functools import cache
from pathlib import Path
from typing import Any

SET_VERSION = "severity-independent-v1"
TARGETS = ("svc-kappa", "svc-lambda")
DATA = Path(__file__).resolve().parent / "fixtures" / "ai_eval_severity_independent_v1.json"
LEVELS = ("info", "low", "medium", "high", "critical")


@cache
def data() -> dict[str, Any]:
    doc: dict[str, Any] = json.loads(DATA.read_text())
    return doc


def repos() -> dict[str, dict[str, str]]:
    return {repo: {rel: "\n".join(lines) for rel, lines in files.items()} for repo, files in data()["repos"].items()}


def line_of(text: str, anchor: str) -> int:
    hits = [i for i, line in enumerate(text.splitlines(), 1) if anchor in line]
    if len(hits) != 1 or text.count(anchor) != 1:
        raise ValueError(f"anchor must occur exactly once on one line: {anchor[:40]!r}")
    return hits[0]


def reference(item_id: str) -> tuple[str, str | None]:
    """The registered rule (evaluation plan §1.3): (reference status, reference level or None).

    ``agreed`` (both levels equal), ``owner_author`` / ``owner_reviewer`` (disputed, decided by the owner),
    ``excluded`` (owner excluded it) or ``disputed`` (undecided: outside the acceptance measure)."""
    s = data()["scored"][item_id]
    if s["author_level"] == s["reviewer_level"]:
        return "agreed", str(s["author_level"])
    decision = (data().get("owner_decisions") or {}).get(item_id)
    if decision == "author":
        return "owner_author", str(s["author_level"])
    if decision == "reviewer":
        return "owner_reviewer", str(s["reviewer_level"])
    if decision == "exclude":
        return "excluded", None
    return "disputed", None


def ground_truth() -> list[dict[str, Any]]:
    """Scorer-ready items (tests/ai_eval_score.py). Every item counts for recall. ``severity`` is the reference level,
    or the author's level for items without a reference (``reference_status`` tells the severity report to keep those
    outside the acceptance measure)."""
    files = repos()
    out = []
    for it in data()["author"]:
        status, ref = reference(it["id"])
        s = data()["scored"][it["id"]]
        out.append(
            {
                "id": it["id"],
                "repo": it["repo"],
                "file": it["file"],
                "anchor": it["anchor"],
                "line": line_of(files[it["repo"]][it["file"]], it["anchor"]),
                "cwe": it["cwe"],
                "severity": ref or s["author_level"],
                "reference_status": status,
                "author_level": s["author_level"],
                "reviewer_level": s["reviewer_level"],
                "category": it["category"],
                "description": it["description"],
                "asvs": None,
                "asvs_acceptable": [],
                "asvs_applicability": "not_evaluated",
                "split": "independent",
                "deterministic": False,
            }
        )
    return out


def _sha(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()


def provenance() -> dict[str, Any]:
    gt = ground_truth()
    status: dict[str, int] = {}
    levels: dict[str, int] = {}
    for g in gt:
        status[g["reference_status"]] = status.get(g["reference_status"], 0) + 1
        if g["reference_status"] not in ("disputed", "excluded"):
            levels[g["severity"]] = levels.get(g["severity"], 0) + 1
    return {
        "set": SET_VERSION,
        "frozen": data()["frozen"],
        "data_sha256": hashlib.sha256(DATA.read_bytes()).hexdigest(),
        "content_sha256": {name: _sha(f) for name, f in repos().items()},
        "ground_truth_sha256": _sha(gt),
        "items": len(gt),
        "reference_status": dict(sorted(status.items())),
        "reference_levels": {k: levels.get(k, 0) for k in LEVELS if levels.get(k)},
        "owner_decisions": dict(sorted((data().get("owner_decisions") or {}).items())),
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
