"""AI finding normalization and cross-run identity (M11 C3, G-16, AC-M11-11).

Model output is not reproducible run to run: the same weakness comes back with a different CWE label (CWE-89 vs
CWE-943), a shifted line range, or split into two findings. SAFE's per-session ``stable_id`` includes the session, so
two runs cannot be compared through it. This module gives every AI finding a **session-independent identity**:

* a **weakness family** from its CWEs through a fixed table written from the CWE definitions (unknown CWE: the CWE
  itself; no CWE: the normalized category);
* its **path**;
* its **line range**.

Within one run, findings with the same path and family whose ranges overlap or lie within ``TOLERANCE_LINES`` are one
normalized finding. Across runs, normalized findings are matched one-to-one on equal path and family and a line
distance within the tolerance (greedy by distance). The identity key is ``path + family + anchor line``; matching
uses the tolerance, so a key difference of a few lines still matches.

This is bookkeeping for comparison, never evidence: a matched AI finding is not more true, a missing one is not
fixed, and confirmed findings never depend on it.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

TOLERANCE_LINES = 10
METHOD = (
    "safe.ai-identity.v1: weakness family from CWE (fixed table) or category; same path and family within "
    f"{TOLERANCE_LINES} lines = one finding; cross-run one-to-one match on path, family and line distance"
)

#: CWE -> weakness family, written from the CWE definitions (M11 C3; not derived from any evaluation answers).
_FAMILIES: dict[str, tuple[str, ...]] = {
    "sql-injection": ("CWE-89", "CWE-564", "CWE-943"),
    "command-injection": ("CWE-77", "CWE-78", "CWE-88", "CWE-214"),
    "code-injection": ("CWE-94", "CWE-95", "CWE-96", "CWE-913", "CWE-1336", "CWE-917"),
    "xss": ("CWE-79", "CWE-80", "CWE-83", "CWE-87"),
    "path-traversal": ("CWE-22", "CWE-23", "CWE-35", "CWE-36", "CWE-73"),
    "link-following": ("CWE-59", "CWE-61", "CWE-62", "CWE-363", "CWE-367"),
    "ssrf": ("CWE-918",),
    "open-redirect": ("CWE-601",),
    "deserialization": ("CWE-502",),
    "xxe": ("CWE-611", "CWE-776"),
    "authentication": ("CWE-287", "CWE-288", "CWE-290", "CWE-294", "CWE-306", "CWE-307", "CWE-308", "CWE-1390"),
    "authorization": ("CWE-284", "CWE-285", "CWE-639", "CWE-862", "CWE-863", "CWE-269", "CWE-266", "CWE-732"),
    "session": ("CWE-384", "CWE-613", "CWE-614", "CWE-1004", "CWE-565"),
    "csrf": ("CWE-352",),
    "credentials": ("CWE-798", "CWE-259", "CWE-321", "CWE-522", "CWE-256", "CWE-257", "CWE-260", "CWE-312"),
    "crypto": ("CWE-326", "CWE-327", "CWE-328", "CWE-916", "CWE-759", "CWE-760", "CWE-347", "CWE-325"),
    "randomness": ("CWE-330", "CWE-331", "CWE-338", "CWE-340"),
    "tls": ("CWE-295", "CWE-296", "CWE-297", "CWE-319", "CWE-757"),
    "information-exposure": ("CWE-200", "CWE-209", "CWE-215", "CWE-532", "CWE-497", "CWE-538", "CWE-359"),
    "resource-exhaustion": ("CWE-400", "CWE-770", "CWE-1333", "CWE-674", "CWE-409", "CWE-834"),
    "input-validation": ("CWE-20", "CWE-1284", "CWE-1287", "CWE-129"),
    "temp-file": ("CWE-377", "CWE-378", "CWE-379", "CWE-459"),
    "file-permissions": ("CWE-276", "CWE-277", "CWE-278", "CWE-279", "CWE-281"),
    "race": ("CWE-362", "CWE-364", "CWE-366"),
    "prototype-pollution": ("CWE-1321",),
    "mass-assignment": ("CWE-915",),
    "debug": ("CWE-489", "CWE-1295"),
    "misconfiguration": ("CWE-16", "CWE-1188", "CWE-942", "CWE-693", "CWE-1021"),
    "integer": ("CWE-190", "CWE-191", "CWE-681"),
    "memory": ("CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-125", "CWE-787", "CWE-416", "CWE-415", "CWE-476"),
    "untrusted-search-path": ("CWE-426", "CWE-427", "CWE-114"),
    "error-handling": ("CWE-703", "CWE-754", "CWE-755", "CWE-390", "CWE-252"),
    "logging": ("CWE-117", "CWE-778", "CWE-223"),
}
CWE_FAMILY: dict[str, str] = {cwe: fam for fam, cwes in _FAMILIES.items() for cwe in cwes}
_CWE_RE = re.compile(r"^CWE-(\d+)$")


def _canonical_cwe(raw: str) -> str | None:
    s = str(raw).strip().upper().replace("_", "-")
    if s.isdigit():
        s = f"CWE-{s}"
    m = _CWE_RE.match(s)
    return f"CWE-{int(m.group(1))}" if m else None


def family(cwes: Iterable[str], category: str | None = None) -> str:
    """The weakness family: the first family any CWE maps to (sorted, so order-independent); otherwise the lowest
    unknown CWE; otherwise the normalized category; otherwise ``unclassified``."""
    canon = sorted({c for c in (_canonical_cwe(x) for x in cwes) if c}, key=lambda c: int(c[4:]))
    fams = sorted({CWE_FAMILY[c] for c in canon if c in CWE_FAMILY})
    if fams:
        return fams[0]
    if canon:
        return canon[0].lower()
    cat = re.sub(r"[^a-z0-9]+", "-", (category or "").lower()).strip("-")
    return cat or "unclassified"


@dataclass
class NormFinding:
    path: str
    family: str
    start_line: int
    end_line: int
    members: list[str] = field(default_factory=list)

    @property
    def identity_key(self) -> str:
        return identity_key(self.path, self.family, self.start_line)

    def distance(self, other: NormFinding) -> int:
        if self.start_line <= other.end_line and other.start_line <= self.end_line:
            return 0
        return min(abs(self.start_line - other.end_line), abs(other.start_line - self.end_line))


def identity_key(path: str, fam: str, start_line: int) -> str:
    """Session-independent identity of a normalized AI finding (informational; matching uses the tolerance)."""
    digest = hashlib.sha256(f"{path}\x1f{fam}\x1f{int(start_line)}".encode()).hexdigest()
    return "AIK-" + digest[:16].upper()


def _cwes_of(f: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for key in ("cwe", "cwe_validated", "cwe_claimed"):
        v = f.get(key)
        if isinstance(v, (list, tuple)):
            out += [str(x) for x in v]
    return out


def normalize(findings: Sequence[dict[str, Any]]) -> list[NormFinding]:
    """Normalize one run's AI findings (dicts with path, start_line, end_line, cwe lists, category, id)."""
    items = sorted(
        (
            NormFinding(
                str(f.get("path") or ""),
                family(_cwes_of(f), f.get("category")),
                int(f.get("start_line") or 0),
                int(f.get("end_line") or f.get("start_line") or 0),
                [str(f.get("id") or "")],
            )
            for f in findings
        ),
        key=lambda n: (n.path, n.family, n.start_line, n.end_line),
    )
    out: list[NormFinding] = []
    for n in items:
        prev = out[-1] if out else None
        if prev is not None and prev.path == n.path and prev.family == n.family and prev.distance(n) <= TOLERANCE_LINES:
            prev.start_line = min(prev.start_line, n.start_line)
            prev.end_line = max(prev.end_line, n.end_line)
            prev.members += n.members
            continue
        out.append(n)
    return out


def match(a: Sequence[NormFinding], b: Sequence[NormFinding]) -> list[tuple[int, int, int]]:
    """One-to-one matches (index in a, index in b, distance): same path and family, distance within the tolerance,
    greedy by smallest distance (ties: path, then indices)."""
    cands = sorted(
        (x.distance(y), x.path, i, j)
        for i, x in enumerate(a)
        for j, y in enumerate(b)
        if x.path == y.path and x.family == y.family and x.distance(y) <= TOLERANCE_LINES
    )
    used_a: set[int] = set()
    used_b: set[int] = set()
    out: list[tuple[int, int, int]] = []
    for d, _path, i, j in cands:
        if i in used_a or j in used_b:
            continue
        used_a.add(i)
        used_b.add(j)
        out.append((i, j, d))
    return out


def jaccard(a: Sequence[NormFinding], b: Sequence[NormFinding]) -> float | None:
    """Matched / (|A| + |B| − matched); None when both are empty (agreement on nothing is no evidence)."""
    if not a and not b:
        return None
    m = len(match(a, b))
    return m / (len(a) + len(b) - m)


def compare_runs(runs: Sequence[Sequence[dict[str, Any]]]) -> dict[str, Any]:
    """Pairwise comparison of repeated runs (normalized); the AC-M11-11 metric and a per-pair breakdown."""
    norm = [normalize(r) for r in runs]
    pairs = []
    for i in range(len(norm)):
        for j in range(i + 1, len(norm)):
            jac = jaccard(norm[i], norm[j])
            pairs.append(
                {
                    "runs": [i, j],
                    "sizes": [len(norm[i]), len(norm[j])],
                    "matched": len(match(norm[i], norm[j])),
                    "jaccard": None if jac is None else round(jac, 3),
                }
            )
    vals = [float(v) for p in pairs if isinstance(v := p["jaccard"], (int, float))]
    return {
        "method": METHOD,
        "raw_sizes": [len(r) for r in runs],
        "normalized_sizes": [len(n) for n in norm],
        "pairs": pairs,
        "mean_jaccard": round(sum(vals) / len(vals), 3) if vals else None,
    }


def diff_sessions(a: Sequence[dict[str, Any]], b: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Two sessions' AI findings, normalized and matched: what both reported, and what only one did. Informational:
    an unmatched finding is neither a fix nor a regression (docs/known-limitations.md)."""
    na, nb = normalize(a), normalize(b)
    m = match(na, nb)
    ia = {i for i, _, _ in m}
    ib = {j for _, j, _ in m}

    def row(n: NormFinding) -> dict[str, Any]:
        return {
            "identity_key": n.identity_key,
            "path": n.path,
            "family": n.family,
            "lines": [n.start_line, n.end_line],
            "findings": n.members,
        }

    return {
        "method": METHOD,
        "matched": [{"a": row(na[i]), "b": row(nb[j]), "line_distance": d} for i, j, d in m],
        "only_in_a": [row(n) for k, n in enumerate(na) if k not in ia],
        "only_in_b": [row(n) for k, n in enumerate(nb) if k not in ib],
        "jaccard": None if (j := jaccard(na, nb)) is None else round(j, 3),
        "note": "AI findings are not reproducible between runs; an unmatched finding is not evidence of a fix or of a "
        "regression. Only confirmed and deterministic scanner findings support longitudinal conclusions.",
    }
