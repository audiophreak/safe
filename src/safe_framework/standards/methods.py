"""Requirement-level verification of official catalogs from deterministic scanner evidence (R4, SAFE 1.2.0).

A *verification-method set* is SAFE-authored, versioned content (``methods/*.yaml``) that says, for each requirement of
one pinned official catalog that SAFE's deterministic scanners can partly check, which scanner results count:

* **FAIL**: a current finding from a listed adapter, at or above the set's severity floor, whose CWE (validated, else
  scanner-claimed) is listed or whose rule matches ``include_rules``, and whose rule passes ``require_rule_match`` and
  is not excluded. Findings the owner dispositioned as false positive do not count. Scanner findings are unconfirmed,
  and the coverage row says so.
* **PARTIALLY VERIFIED**: no such finding, and a listed coverage adapter ran successfully over files in a language its
  rules cover. A clean scanner result is never PASS (every method is ``scope: partial`` and lists its gap).
* **NOT TESTED** otherwise, with a per-requirement reason: no method exists, the scanner did not run, failed, was
  partial (for example a stale vulnerability database), or had no rules for the target's languages.

Absence of findings alone never yields a result, and mapping a finding to a requirement is never verification on its
own. Results are recomputed from the assessment's immutable records on every read; they are bound to the method set's
version and SHA-256.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from dataclasses import dataclass
from functools import cache
from importlib import resources
from typing import Any, Literal

import yaml
from pydantic import Field, field_validator, model_validator

from safe_framework.scanners.adapters import SAST_LANGUAGE_SUFFIXES
from safe_framework.schemas.common import StrictModel
from safe_framework.standards.models import NormalizedCatalog, RequirementResult, ResultOutcome

#: Prefix of ``RequirementResult.source`` for method-derived results (coverage wording depends on it).
METHOD_SOURCE_PREFIX = "method "
NO_METHOD_REASON = (
    "no SAFE deterministic verification method for this requirement; it needs manual, design, configuration or "
    "dynamic verification outside the deterministic profile"
)
SUCCEEDED = ("succeeded_clean", "succeeded_findings")
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
KNOWN_ADAPTERS = frozenset(
    {"gitleaks", "gitleaks-history", "osv-scanner", "osv-os", "syft", "shellcheck", "semgrep", "bandit", "semgrep-iac"}
)
#: Adapters that report only for one language (their successful run implies files in it).
SINGLE_LANGUAGE_ADAPTERS = {"bandit": "python", "shellcheck": "bash"}


class FindingCriteria(StrictModel):
    adapters: tuple[str, ...] = Field(min_length=1)
    cwe: tuple[int, ...] = ()
    include_rules: tuple[str, ...] = ()
    exclude_rules: tuple[str, ...] = ()
    require_rule_match: str | None = None
    any_finding: bool = False

    @field_validator("adapters")
    @classmethod
    def _known(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        unknown = set(v) - KNOWN_ADAPTERS
        if unknown:
            raise ValueError(f"unknown adapters {sorted(unknown)}")
        return v

    @model_validator(mode="after")
    def _selective(self) -> FindingCriteria:
        if not (self.any_finding or self.cwe or self.include_rules):
            raise ValueError("a method needs CWEs, include_rules or any_finding")
        optional = (self.require_rule_match,) if self.require_rule_match is not None else ()
        for pattern in (*self.include_rules, *self.exclude_rules, *optional):
            re.compile(pattern)
        return self


class CoverageCriteria(StrictModel):
    adapters: tuple[str, ...] = Field(min_length=1)
    #: SAST languages whose analysis makes a clean run count (empty: the adapter is language-independent).
    languages: tuple[str, ...] = ()
    #: The run must report at least one parsed package (dependency scanners): a clean scan of nothing is no evidence.
    require_packages: bool = False

    @field_validator("languages")
    @classmethod
    def _languages(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        unknown = set(v) - set(SAST_LANGUAGE_SUFFIXES)
        if unknown:
            raise ValueError(f"no SAST rules for languages {sorted(unknown)}")
        return v


class Method(StrictModel):
    requirement: str = Field(min_length=1, max_length=40)
    title: str = Field(min_length=3, max_length=200)
    scope: Literal["partial"] = "partial"
    findings: FindingCriteria
    coverage: CoverageCriteria
    gap: str = Field(min_length=10, max_length=600)
    #: Wording for FAIL rows when the generic "finding(s) from deterministic scanners" note would overstate.
    fail_note: str | None = Field(default=None, max_length=300)


class MethodSet(StrictModel):
    method_set_id: str = Field(pattern=r"^[a-z][a-z0-9-]{1,48}$")
    version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    catalog_id: str
    catalog_version: str
    title: str
    severity_floor: Literal["low", "medium", "high"] = "medium"
    methods: tuple[Method, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _unique(self) -> MethodSet:
        ids = [m.requirement for m in self.methods]
        if len(ids) != len(set(ids)):
            raise ValueError("a requirement has at most one method")
        return self


@dataclass(frozen=True)
class LoadedMethodSet:
    methods: MethodSet
    sha256: str

    def identity(self) -> dict[str, Any]:
        return {
            "method_set_id": self.methods.method_set_id,
            "version": self.methods.version,
            "sha256": self.sha256,
            "methods": len(self.methods.methods),
        }


@cache
def load_method_sets() -> dict[tuple[str, str], LoadedMethodSet]:
    out: dict[tuple[str, str], LoadedMethodSet] = {}
    for entry in sorted(resources.files("safe_framework.standards").joinpath("methods").iterdir(), key=str):
        if not entry.name.endswith(".yaml"):
            continue
        raw = entry.read_bytes()
        ms = MethodSet.model_validate(yaml.safe_load(raw))
        key = (ms.catalog_id, ms.catalog_version)
        if key in out:
            raise ValueError(f"two verification-method sets for {key}")
        out[key] = LoadedMethodSet(ms, hashlib.sha256(raw).hexdigest())
    return out


def method_set_for(cat: NormalizedCatalog) -> LoadedMethodSet | None:
    """The method set for a pinned catalog version, or None (requirements then stay NOT TESTED without a method)."""
    return load_method_sets().get((cat.catalog_id, cat.version))


def check_against(loaded: LoadedMethodSet, cat: NormalizedCatalog) -> list[str]:
    """Requirement ids of the method set that the pinned catalog does not contain (empty when consistent)."""
    have = {i.id for i in cat.items if i.text}
    return [m.requirement for m in loaded.methods.methods if m.requirement not in have]


def _cwes(values: list[Any]) -> set[int]:
    out: set[int] = set()
    for v in values:
        m = re.search(r"(\d+)", str(v))
        if m:
            out.add(int(m.group(1)))
    return out


@dataclass(frozen=True)
class _Finding:
    id: str
    ref: str
    kind: str
    severity: str
    cwes: frozenset[int]
    rule: str
    adapter: str
    evidence_id: str | None
    run_id: str


def _matches(c: FindingCriteria, f: _Finding, floor: str) -> bool:
    if f.adapter not in c.adapters:
        return False
    if not c.any_finding and SEVERITY_RANK.get(f.severity, 0) < SEVERITY_RANK[floor]:
        return False
    if any(re.search(p, f.rule) for p in c.exclude_rules):
        return False
    if c.require_rule_match is not None and not re.search(c.require_rule_match, f.rule):
        return False
    return c.any_finding or bool(set(c.cwe) & f.cwes) or any(re.search(p, f.rule) for p in c.include_rules)


_SEMGREP_SEVERITY = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
_BANDIT_SEVERITY = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}


def _observation_severity(adapter: str, raw: dict[str, Any], fallback: str) -> str:
    """Severity of this observation (a finding's stored severity is the maximum over all its observations)."""
    if adapter in ("semgrep", "semgrep-iac"):
        return _SEMGREP_SEVERITY.get(str(raw.get("severity")), fallback)
    if adapter == "bandit":
        return _BANDIT_SEVERITY.get(str(raw.get("issue_severity")), fallback)
    return fallback


def _run_languages(adapter: str, coverage: dict[str, Any]) -> set[str] | None:
    """Languages a successful run analysed; None when the run did not record them (treated as no coverage)."""
    if adapter in SINGLE_LANGUAGE_ADAPTERS:
        return {SINGLE_LANGUAGE_ADAPTERS[adapter]}
    langs = coverage.get("languages_scanned")
    if not isinstance(langs, dict):
        return None
    return {k for k, n in langs.items() if isinstance(n, int) and n > 0}


def method_results_for(
    conn: sqlite3.Connection, assessment_id: str, cat: NormalizedCatalog, loaded: LoadedMethodSet
) -> tuple[list[RequirementResult], dict[str, str]]:
    """Results for the requirements that have a method, plus a NOT TESTED reason for every other requirement."""
    ms = loaded.methods
    source = f"{METHOD_SOURCE_PREFIX}{ms.method_set_id}@{ms.version}"
    reasons: dict[str, str] = {i.id: NO_METHOD_REASON for i in cat.items if i.text}
    epoch_row = conn.execute("SELECT run_epoch FROM assessments WHERE id=?", (assessment_id,)).fetchone()
    epoch = int(epoch_row["run_epoch"]) if epoch_row else 0
    runs: dict[str, sqlite3.Row] = {}
    for r in conn.execute(
        "SELECT id, adapter_id, outcome, reason, coverage_json, evidence_ids_json FROM scanner_runs"
        " WHERE assessment_id=? AND run_epoch=? ORDER BY created_at, id",
        (assessment_id, epoch),
    ):
        runs[r["adapter_id"]] = r  # the latest run of each adapter in the current epoch
    current_runs = {r["id"] for r in runs.values()}
    disposition: dict[str, str] = {}
    for r in conn.execute(
        "SELECT finding_ref, disposition FROM finding_dispositions WHERE assessment_id=? ORDER BY id", (assessment_id,)
    ):
        disposition[r["finding_ref"]] = r["disposition"]
    findings: list[_Finding] = []
    for r in conn.execute(
        "SELECT f.id, f.fingerprint, f.kind, f.severity, f.cwe_json, f.cwe_claimed_json, f.cwe_status, o.tool_rule,"
        " o.raw_json, o.evidence_id, o.scanner_run_id, s.adapter_id FROM findings f"
        " JOIN finding_observations o ON o.finding_id = f.id JOIN scanner_runs s ON s.id = o.scanner_run_id"
        " WHERE f.assessment_id=? ORDER BY f.id, o.tool_rule",
        (assessment_id,),
    ):
        if r["scanner_run_id"] not in current_runs:
            continue
        ref = f"static:{r['fingerprint']}"
        if disposition.get(ref) == "false_positive":
            continue
        cwes = _cwes(json.loads(r["cwe_json"] or "[]"))
        if not cwes and str(r["cwe_status"] or "").startswith("unvalidated"):
            # No CWE release pinned by the assessment: the scanner's claimed CWEs are all there is. CWEs the pinned
            # catalog refused never count.
            cwes = _cwes(json.loads(r["cwe_claimed_json"] or "[]"))
        try:
            raw = json.loads(r["raw_json"] or "{}")
        except ValueError:
            raw = {}
        findings.append(
            _Finding(
                r["id"],
                ref,
                r["kind"],
                _observation_severity(r["adapter_id"], raw if isinstance(raw, dict) else {}, r["severity"]),
                frozenset(cwes),
                str(r["tool_rule"]),
                r["adapter_id"],
                r["evidence_id"],
                r["scanner_run_id"],
            )
        )
    out: list[RequirementResult] = []
    for m in ms.methods:
        hits = [f for f in findings if _matches(m.findings, f, ms.severity_floor)]
        if hits:
            ids = tuple(sorted({f.id for f in hits}))
            evidence: set[str] = {f.evidence_id for f in hits if f.evidence_id}
            for f in hits:
                run = next((x for x in runs.values() if x["id"] == f.run_id), None)
                if run is not None:
                    evidence.update(json.loads(run["evidence_ids_json"]))
            rules = sorted({f.rule for f in hits})
            unconfirmed = sum(1 for f in hits if f.kind != "source_confirmed")
            note = (m.fail_note + ": " if m.fail_note else "") + (
                f"{len(ids)} finding(s) from deterministic scanners ({', '.join(rules[:4])}"
                f"{', …' if len(rules) > 4 else ''}); "
                + (f"{unconfirmed} unconfirmed scanner observation(s): triage pending" if unconfirmed else "confirmed")
            )
            out.append(
                RequirementResult(
                    assessment_id=assessment_id,
                    catalog_id=cat.catalog_id,
                    requirement_id=m.requirement,
                    source=source,
                    outcome=ResultOutcome.FAIL,
                    finding_ids=ids,
                    evidence_ids=tuple(sorted(evidence)),
                    gaps=(note[:400],),
                )
            )
            reasons.pop(m.requirement, None)
            continue
        covered: list[tuple[str, set[str] | None]] = []
        problems: list[str] = []
        for adapter in m.coverage.adapters:
            run = runs.get(adapter)
            if run is None:
                problems.append(f"{adapter}: did not run")
                continue
            if run["outcome"] not in SUCCEEDED:
                problems.append(f"{adapter}: {run['outcome']}")
                continue
            cov = json.loads(run["coverage_json"] or "{}")
            if m.coverage.require_packages and not (isinstance(cov.get("packages"), int) and cov["packages"] > 0):
                problems.append(f"{adapter}: no packages parsed")
                continue
            if not m.coverage.languages:
                covered.append((adapter, None))
                continue
            langs = _run_languages(adapter, cov)
            if langs is None:
                problems.append(f"{adapter}: language coverage not recorded (scan predates SAFE 1.2.0)")
                continue
            relevant = langs & set(m.coverage.languages)
            if not relevant:
                problems.append(f"{adapter}: no files in {', '.join(m.coverage.languages)}")
                continue
            covered.append((adapter, relevant))
        if not covered:
            reasons[m.requirement] = f"{source} ({m.title}): no usable scanner result — {'; '.join(problems)}"[:400]
            continue
        evidence = set()
        for adapter, _ in covered:
            evidence.update(json.loads(runs[adapter]["evidence_ids_json"]))
        gaps = [m.gap]
        if m.coverage.languages:
            analysed = sorted({lang for _, langs_ in covered for lang in (langs_ or set())})
            gaps.append(
                f"analysed by {', '.join(a for a, _ in covered)} in {', '.join(analysed)} only; other languages are "
                "not checked for this requirement"
            )
        if not evidence:
            reasons[m.requirement] = f"{source} ({m.title}): the successful scan stored no evidence"[:400]
            continue
        out.append(
            RequirementResult(
                assessment_id=assessment_id,
                catalog_id=cat.catalog_id,
                requirement_id=m.requirement,
                source=source,
                outcome=ResultOutcome.PARTIAL,
                evidence_ids=tuple(sorted(evidence)),
                gaps=tuple(g[:400] for g in gaps),
            )
        )
        reasons.pop(m.requirement, None)
    return out, reasons
