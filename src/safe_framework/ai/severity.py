"""SAFE contextual severity for AI findings (ADR-0047, rubric ``safe.severity-rubric.v1``).

The challenge model answers the rubric's eleven CVSS v4.0 base metric questions for each candidate finding
(docs/m8-severity-rubric.md). This module turns those answers into SAFE's severity deterministically:

- it validates every value against the CVSS v4.0 base metric definitions (an incomplete or invalid answer yields no
  assessment, never a guessed one);
- it builds the vector itself and scores it with SAFE's calculator over the pinned FIRST tables (a model never
  supplies a score);
- it maps the score to SAFE's level with the CVSS v4.0 qualitative bands (``NONE`` -> ``info``).

The result is SAFE's internal severity derivation. It is never stored or reported as a CVSS score of the finding
(``cvss`` stays reserved for publisher-supplied vectors), never changes a finding's status or evidence class, and the
reviewer's proposed severity is kept unchanged beside it.
"""

from __future__ import annotations

from typing import Any, Final

from safe_framework.errors import ValidationFailed
from safe_framework.policy.context import DeploymentContext, adjust_metrics, as_record
from safe_framework.standards import cvss4

RUBRIC: Final = "safe.severity-rubric.v1"
BASE_METRICS: Final[tuple[str, ...]] = ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA")
#: CVSS v4.0 qualitative rating -> SAFE severity
LEVEL: Final[dict[str, str]] = {
    "NONE": "info",
    "LOW": "low",
    "MEDIUM": "medium",
    "HIGH": "high",
    "CRITICAL": "critical",
}
METHOD: Final = (
    "ADR-0047: rubric metrics answered by the challenge model; vector built and scored by SAFE (FIRST CVSS v4.0 "
    "tables); SAFE's internal severity derivation, not a CVSS score of the finding"
)


def vector(metrics: dict[str, str]) -> str:
    """The base vector SAFE builds from the rubric answers. Raises ValidationFailed on a missing or invalid value."""
    missing = [m for m in BASE_METRICS if m not in metrics]
    extra = sorted(set(metrics) - set(BASE_METRICS))
    if missing or extra:
        raise ValidationFailed(f"rubric metrics incomplete (missing {missing}, unexpected {extra})")
    for m in BASE_METRICS:
        allowed = tuple(v for v in cvss4.ALLOWED[m] if v != "S")  # SI/SA "S" exists only as an environmental value
        if metrics[m] not in allowed:
            raise ValidationFailed(f"rubric metric {m} has an invalid value")
    return cvss4.PREFIX + "/".join(f"{m}:{metrics[m]}" for m in BASE_METRICS)


def assess(
    metrics: dict[str, str] | None,
    *,
    rationale: str,
    model: str,
    unit_key: str,
    tables: cvss4.CvssTables | None,
    context: DeploymentContext | None = None,
) -> dict[str, Any]:
    """A rubric assessment record. ``valid`` is False (with ``reason``) when SAFE cannot derive a severity.

    M11 C3 (AC-M11-12): an owner-declared deployment context adjusts the answered metrics before the vector is built
    (it only ever lowers reachability or impact); the model's answers are kept as ``metrics_as_answered``."""
    rec: dict[str, Any] = {
        "rubric": RUBRIC,
        "method": METHOD,
        "metrics": dict(metrics) if metrics else None,
        "rationale": rationale,
        "model": model,
        "unit_key": unit_key,
        "valid": False,
        "vector": None,
        "score": None,
        "level": None,
        "tables": None,
        "reason": None,
    }
    if not metrics:
        rec["reason"] = "the challenge answer has no rubric metrics"
        return rec
    ctx = context or DeploymentContext()
    rec["context"] = as_record(ctx)
    if ctx.specified:
        adjusted, notes = adjust_metrics(dict(metrics), ctx)
        rec["metrics_as_answered"] = dict(metrics)
        rec["context_adjustments"] = notes
        rec["metrics"] = adjusted
        metrics = adjusted
    else:
        rec["context_adjustments"] = []
    try:
        vec = vector(metrics)
    except ValidationFailed as exc:
        rec["reason"] = str(exc)
        return rec
    rec["vector"] = vec
    if tables is None:
        rec["reason"] = "FIRST CVSS v4.0 tables not imported; no severity derived"
        return rec
    if tables.synthetic:
        rec["reason"] = "synthetic CVSS tables are never used for a severity"
        return rec
    res = cvss4.score(vec, tables)
    rec.update(valid=True, score=res.score, level=LEVEL[res.severity], tables=res.tables_source)
    return rec


def final_severity(proposed: str, assessment: dict[str, Any] | None) -> tuple[str, str]:
    """(severity, source): the rubric level when a valid assessment exists, otherwise the reviewer's proposal."""
    if assessment and assessment.get("valid") and assessment.get("level") in LEVEL.values():
        return str(assessment["level"]), "rubric"
    return proposed, "proposed"
