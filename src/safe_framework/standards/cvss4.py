"""Deterministic CVSS v4.0 calculator (FIRST CVSS v4.0 specification §8; requirement STD-04).

The scoring algorithm (macrovector equivalence classes EQ1–EQ6, interpolation by severity
distance) is implemented here. Its *data* — the macrovector score lookup table and the
"max composed" / "max severity" tables — is never typed in by hand: it is loaded from the FIRST
reference implementation imported as a pinned catalog (``first-cvss-v4-tables``). Scores are always
computed by this module, never by a model (AI-03).
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from itertools import product
from typing import Any, Final

from safe_framework.errors import ValidationFailed

PREFIX: Final = "CVSS:4.0/"

# Metric order and allowed values (specification §7 / vector string format).
METRICS: Final[tuple[tuple[str, tuple[str, ...], bool], ...]] = (
    ("AV", ("N", "A", "L", "P"), True),
    ("AC", ("L", "H"), True),
    ("AT", ("N", "P"), True),
    ("PR", ("N", "L", "H"), True),
    ("UI", ("N", "P", "A"), True),
    ("VC", ("H", "L", "N"), True),
    ("VI", ("H", "L", "N"), True),
    ("VA", ("H", "L", "N"), True),
    ("SC", ("H", "L", "N"), True),
    ("SI", ("H", "L", "N"), True),
    ("SA", ("H", "L", "N"), True),
    ("E", ("X", "A", "P", "U"), False),
    ("CR", ("X", "H", "M", "L"), False),
    ("IR", ("X", "H", "M", "L"), False),
    ("AR", ("X", "H", "M", "L"), False),
    ("MAV", ("X", "N", "A", "L", "P"), False),
    ("MAC", ("X", "L", "H"), False),
    ("MAT", ("X", "N", "P"), False),
    ("MPR", ("X", "N", "L", "H"), False),
    ("MUI", ("X", "N", "P", "A"), False),
    ("MVC", ("X", "H", "L", "N"), False),
    ("MVI", ("X", "H", "L", "N"), False),
    ("MVA", ("X", "H", "L", "N"), False),
    ("MSC", ("X", "H", "L", "N"), False),
    ("MSI", ("X", "S", "H", "L", "N"), False),
    ("MSA", ("X", "S", "H", "L", "N"), False),
    ("S", ("X", "N", "P"), False),
    ("AU", ("X", "N", "Y"), False),
    ("R", ("X", "A", "U", "I"), False),
    ("V", ("X", "D", "C"), False),
    ("RE", ("X", "L", "M", "H"), False),
    ("U", ("X", "Clear", "Green", "Amber", "Red"), False),
)
METRIC_ORDER: Final = {name: i for i, (name, _, _) in enumerate(METRICS)}
ALLOWED: Final = {name: values for name, values, _ in METRICS}
MANDATORY: Final = tuple(name for name, _, required in METRICS if required)

# Severity "levels" used for distances (reference implementation constants, specification §8.2).
LEVELS: Final[dict[str, dict[str, float]]] = {
    "AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3},
    "PR": {"N": 0.0, "L": 0.1, "H": 0.2},
    "UI": {"N": 0.0, "P": 0.1, "A": 0.2},
    "AC": {"L": 0.0, "H": 0.1},
    "AT": {"N": 0.0, "P": 0.1},
    "VC": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VI": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VA": {"H": 0.0, "L": 0.1, "N": 0.2},
    "SC": {"H": 0.1, "L": 0.2, "N": 0.3},
    "SI": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "SA": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "CR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "IR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "AR": {"H": 0.0, "M": 0.1, "L": 0.2},
}
DISTANCE_METRICS: Final = ("AV", "PR", "UI", "AC", "AT", "VC", "VI", "VA", "SC", "SI", "SA", "CR", "IR", "AR")
STEP: Final = 0.1


@dataclass(frozen=True)
class CvssTables:
    """Reference data imported from FIRST's calculator (never hand-written)."""

    lookup: dict[str, float]
    max_composed: dict[str, Any]
    max_severity: dict[str, Any]
    source: str
    synthetic: bool = False

    @classmethod
    def from_catalog_data(cls, data: dict[str, Any], *, source: str, synthetic: bool = False) -> CvssTables:
        try:
            lookup = {str(k): float(v) for k, v in data["lookup"].items()}
            max_composed = dict(data["max_composed"])
            max_severity = dict(data["max_severity"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValidationFailed("CVSS tables are incomplete") from exc
        if not synthetic and len(lookup) != 270:
            raise ValidationFailed(f"CVSS v4.0 lookup table must contain 270 macrovectors (got {len(lookup)})")
        for key in ("eq1", "eq2", "eq3", "eq4", "eq5"):
            if key not in max_composed:
                raise ValidationFailed(f"CVSS max_composed table lacks {key}")
        for key in ("eq1", "eq2", "eq3eq6", "eq4"):
            if key not in max_severity:
                raise ValidationFailed(f"CVSS max_severity table lacks {key}")
        return cls(lookup, max_composed, max_severity, source, synthetic)


@dataclass(frozen=True)
class CvssResult:
    vector: str
    score: float
    severity: str
    macrovector: str
    nomenclature: str
    tables_source: str
    synthetic_tables: bool


def parse_vector(vector: str) -> dict[str, str]:
    """Strict parse: prefix, known metrics, allowed values, canonical order, no duplicates."""
    if not vector.startswith(PREFIX):
        raise ValidationFailed("CVSS v4.0 vectors start with 'CVSS:4.0/'")
    body = vector[len(PREFIX) :]
    if not body or body.endswith("/"):
        raise ValidationFailed("malformed CVSS vector")
    out: dict[str, str] = {}
    last = -1
    for part in body.split("/"):
        name, sep, value = part.partition(":")
        if not sep or name not in ALLOWED:
            raise ValidationFailed(f"unknown CVSS v4.0 metric {name!r}")
        if name in out:
            raise ValidationFailed(f"duplicate CVSS metric {name}")
        if value not in ALLOWED[name]:
            raise ValidationFailed(f"invalid value {value!r} for CVSS metric {name}")
        if METRIC_ORDER[name] < last:
            raise ValidationFailed("CVSS metrics are not in the specified order")
        last = METRIC_ORDER[name]
        out[name] = value
    missing = [m for m in MANDATORY if m not in out]
    if missing:
        raise ValidationFailed(f"missing mandatory base metrics: {', '.join(missing)}")
    for name, _, _ in METRICS:
        out.setdefault(name, "X")
    return out


def _m(metrics: dict[str, str], name: str) -> str:
    """Effective value: modified metric if set, else base; E:X→A, CR/IR/AR:X→H (specification §8)."""
    selected = metrics[name]
    if name == "E" and selected == "X":
        return "A"
    if name in ("CR", "IR", "AR") and selected == "X":
        return "H"
    modified = metrics.get("M" + name)
    if modified is not None and modified != "X":
        return modified
    return selected


def macrovector(metrics: dict[str, str]) -> str:
    def m(name: str) -> str:
        return _m(metrics, name)

    av, pr, ui = m("AV"), m("PR"), m("UI")
    if av == "N" and pr == "N" and ui == "N":
        eq1 = 0
    elif (av == "N" or pr == "N" or ui == "N") and av != "P":
        eq1 = 1
    else:
        eq1 = 2
    eq2 = 0 if (m("AC") == "L" and m("AT") == "N") else 1
    vc, vi, va = m("VC"), m("VI"), m("VA")
    if vc == "H" and vi == "H":
        eq3 = 0
    elif vc == "H" or vi == "H" or va == "H":
        eq3 = 1
    else:
        eq3 = 2
    if metrics["MSI"] == "S" or metrics["MSA"] == "S":
        eq4 = 0
    elif m("SC") == "H" or m("SI") == "H" or m("SA") == "H":
        eq4 = 1
    else:
        eq4 = 2
    eq5 = {"A": 0, "P": 1, "U": 2}[m("E")]
    eq6 = 0 if (m("CR") == "H" and vc == "H") or (m("IR") == "H" and vi == "H") or (m("AR") == "H" and va == "H") else 1
    return f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6}"


def severity_rating(score: float) -> str:
    if score == 0.0:
        return "NONE"
    if score < 4.0:
        return "LOW"
    if score < 7.0:
        return "MEDIUM"
    if score < 9.0:
        return "HIGH"
    return "CRITICAL"


def nomenclature(metrics: dict[str, str]) -> str:
    threat = metrics["E"] != "X"
    env = any(metrics[n] != "X" for n in ("CR", "IR", "AR")) or any(
        metrics[n] != "X" for n, _, _ in METRICS if n.startswith("M")
    )
    return "CVSS-B" + ("T" if threat else "") + ("E" if env else "")


def _round1(value: float) -> float:
    """``Math.round(value * 10) / 10`` with JavaScript semantics (ties toward +infinity)."""
    x = value * 10
    r = math.floor(x)
    if x - r >= 0.5:
        r += 1
    return r / 10


def _get(tables: CvssTables, key: str) -> float | None:
    return tables.lookup.get(key)


def _parse_max_vector(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in text.strip("/").split("/"):
        name, _, value = part.partition(":")
        out[name] = value
    return out


def score(vector: str, tables: CvssTables) -> CvssResult:
    metrics = parse_vector(vector)
    mv = macrovector(metrics)
    nom = nomenclature(metrics)
    if all(_m(metrics, n) == "N" for n in ("VC", "VI", "VA", "SC", "SI", "SA")):
        return CvssResult(vector, 0.0, "NONE", mv, nom, tables.source, tables.synthetic)
    value = _get(tables, mv)
    if value is None:
        raise ValidationFailed(f"macrovector {mv} missing from the CVSS lookup table")
    eq1, eq2, eq3, eq4, eq5, eq6 = (int(c) for c in mv)

    def at(e1: int, e2: int, e3: int, e4: int, e5: int, e6: int) -> float | None:
        return _get(tables, f"{e1}{e2}{e3}{e4}{e5}{e6}")

    s_eq1 = at(eq1 + 1, eq2, eq3, eq4, eq5, eq6)
    s_eq2 = at(eq1, eq2 + 1, eq3, eq4, eq5, eq6)
    if (eq3 == 1 and eq6 == 1) or (eq3 == 0 and eq6 == 1):
        s_eq3eq6 = at(eq1, eq2, eq3 + 1, eq4, eq5, eq6)
    elif eq3 == 1 and eq6 == 0:
        s_eq3eq6 = at(eq1, eq2, eq3, eq4, eq5, eq6 + 1)
    elif eq3 == 0 and eq6 == 0:
        left = at(eq1, eq2, eq3, eq4, eq5, eq6 + 1)
        right = at(eq1, eq2, eq3 + 1, eq4, eq5, eq6)
        # Reference: `left > right ? left : right`; a comparison with a missing value is false.
        s_eq3eq6 = left if (left is not None and right is not None and left > right) else right
    else:
        s_eq3eq6 = at(eq1, eq2, eq3 + 1, eq4, eq5, eq6 + 1)
    s_eq4 = at(eq1, eq2, eq3, eq4 + 1, eq5, eq6)
    s_eq5 = at(eq1, eq2, eq3, eq4, eq5 + 1, eq6)

    mc = tables.max_composed
    eq1_maxes = mc["eq1"][str(eq1)]
    eq2_maxes = mc["eq2"][str(eq2)]
    eq3_eq6_maxes = mc["eq3"][str(eq3)][str(eq6)]
    eq4_maxes = mc["eq4"][str(eq4)]
    eq5_maxes = mc["eq5"][str(eq5)]
    distances: dict[str, float] = {}
    for combo in product(eq1_maxes, eq2_maxes, eq3_eq6_maxes, eq4_maxes, eq5_maxes):
        maxv = _parse_max_vector("/".join(c.strip("/") for c in combo))
        distances = {n: LEVELS[n][_m(metrics, n)] - LEVELS[n][maxv[n]] for n in DISTANCE_METRICS}
        if all(v >= 0 for v in distances.values()):
            break  # reference: the first dominating maximal vector; otherwise the last one examined
    if not distances:
        raise ValidationFailed("CVSS max_composed table has no maximal vectors for this macrovector")

    cur_eq1 = distances["AV"] + distances["PR"] + distances["UI"]
    cur_eq2 = distances["AC"] + distances["AT"]
    cur_eq3eq6 = (
        distances["VC"] + distances["VI"] + distances["VA"] + distances["CR"] + distances["IR"] + distances["AR"]
    )
    cur_eq4 = distances["SC"] + distances["SI"] + distances["SA"]

    ms = tables.max_severity
    max_eq1 = float(ms["eq1"][str(eq1)]) * STEP
    max_eq2 = float(ms["eq2"][str(eq2)]) * STEP
    max_eq3eq6 = float(ms["eq3eq6"][str(eq3)][str(eq6)]) * STEP
    max_eq4 = float(ms["eq4"][str(eq4)]) * STEP

    normalized: list[float] = []
    for available_score, current, maximum in (
        (s_eq1, cur_eq1, max_eq1),
        (s_eq2, cur_eq2, max_eq2),
        (s_eq3eq6, cur_eq3eq6, max_eq3eq6),
        (s_eq4, cur_eq4, max_eq4),
    ):
        if available_score is None:
            continue
        available = value - available_score
        if maximum == 0:
            raise ValidationFailed("CVSS max_severity table contains a zero depth")
        normalized.append(available * (current / maximum))
    if s_eq5 is not None:
        normalized.append(0.0)  # EQ5 has no intra-macrovector distance (percentage 0)
    mean = 0.0
    if normalized:
        total = 0.0
        for n in normalized:
            total = total + n
        mean = total / len(normalized)
    final = _round1(min(10.0, max(0.0, value - mean)))
    return CvssResult(vector, final, severity_rating(final), mv, nom, tables.source, tables.synthetic)
