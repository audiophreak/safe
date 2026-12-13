"""Typed scanner adapters (M3; scanner-strategy §4, AC-M3-01).

Each adapter declares the tool it drives, the assessment phase and discipline it serves, the
target kinds it supports, how to build a sandboxed invocation (fixed argv, SAFE-owned
configuration, target configuration neutralized), and how to interpret the result. Failure is
never clean: a missing or malformed report, a non-success exit code, a timeout, a cancellation, a
resource-limit hit or an escaped process each produce a non-clean outcome. Adapters never execute
target content and never contact the network (the sandbox enforces both).
"""

from __future__ import annotations

import dataclasses
import json
import os
import re
import sys
from abc import ABC, abstractmethod
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from importlib import resources
from pathlib import Path
from typing import Any

from safe_framework.fsutil import read_contained
from safe_framework.scanners.execution import Job, JobRequest, Limits
from safe_framework.scanners.iac_resource import resource_inventory, resource_key
from safe_framework.scanners.toolchain import InstalledTool

MAX_REPORT_BYTES = 128 * 1024 * 1024
SHELL_SUFFIXES = (".sh", ".bash", ".zsh", ".ksh")
SCA_MANIFESTS = (
    "requirements.txt",
    "poetry.lock",
    "Pipfile.lock",
    "uv.lock",
    "pdm.lock",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "go.mod",
    "Cargo.lock",
    "Package.resolved",
    "Gemfile.lock",
    "composer.lock",
)
#: Ecosystem of each dependency manifest OSV-Scanner reads, and the ecosystems SAFE's offline application database
#: covers (scanners/tools.yaml, data item osv-db). Manifests of other ecosystems are never reported as clean.
MANIFEST_ECOSYSTEM = {
    "requirements.txt": "PyPI",
    "poetry.lock": "PyPI",
    "Pipfile.lock": "PyPI",
    "uv.lock": "PyPI",
    "pdm.lock": "PyPI",
    "package-lock.json": "npm",
    "yarn.lock": "npm",
    "pnpm-lock.yaml": "npm",
    "go.mod": "Go",
    "Cargo.lock": "crates.io",
    "Package.resolved": "SwiftURL",
    "Gemfile.lock": "RubyGems",
    "composer.lock": "Packagist",
}
OSV_APP_ECOSYSTEMS = ("PyPI", "npm", "Go", "crates.io")


def unmatched_manifests(files: Iterable[str]) -> list[str]:
    """Manifests whose ecosystem has no offline database, as ``Ecosystem (path)``, sorted."""
    out = set()
    for f in files:
        eco = MANIFEST_ECOSYSTEM.get(os.path.basename(f))
        if eco is not None and eco not in OSV_APP_ECOSYSTEMS:
            out.add(f"{eco} ({f})")
    return sorted(out)


SHELLCHECK_QUOTING = {2086, 2046, 2068, 2048, 2206, 2207, 2016}


class Outcome(StrEnum):
    SUCCEEDED_FINDINGS = "succeeded_findings"
    SUCCEEDED_CLEAN = "succeeded_clean"
    PARTIAL = "partial"
    TOOL_ERROR = "tool_error"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"
    UNSUPPORTED = "unsupported"
    UNAVAILABLE = "unavailable"
    CONTAINMENT_UNAVAILABLE = "containment_unavailable"
    NOT_AUTHORIZED = "not_authorized"


@dataclass(frozen=True)
class RawFinding:
    tool: str
    rule: str
    discipline: str  # secrets | sca | sast | configuration
    kind: str  # scanner_observation | source_confirmed | suspected_vulnerability
    title: str
    severity: str  # critical | high | medium | low | info
    path: str | None
    start_line: int | None = None
    end_line: int | None = None
    cwe_claimed: tuple[str, ...] = ()
    cve: tuple[str, ...] = ()
    advisories: tuple[str, ...] = ()
    cvss_vectors: tuple[tuple[str, str], ...] = ()
    detail: dict[str, Any] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class CheckRecord:
    check_id: str
    path: str
    outcome: str  # pass | fail | observation
    detail: str
    data: dict[str, Any] = field(default_factory=dict)


@dataclass
class ScanResult:
    outcome: Outcome
    reason: str
    findings: list[RawFinding] = field(default_factory=list)
    checks: list[CheckRecord] = field(default_factory=list)
    coverage: dict[str, Any] = field(default_factory=dict)
    artifacts: dict[str, Path] = field(default_factory=dict)  # e.g. {"sbom": path}
    raw_files: dict[str, Path] = field(default_factory=dict)  # stored as evidence before normalization


@dataclass(frozen=True)
class TargetFacts:
    kind: str  # source_repository | git_revision | artifact | container_image
    snapshot: Path
    files: tuple[str, ...]  # relative paths of regular files in the snapshot

    def any_suffix(self, suffixes: tuple[str, ...]) -> bool:
        return any(f.endswith(suffixes) for f in self.files)

    def any_name(self, names: tuple[str, ...]) -> bool:
        return any(os.path.basename(f) in names for f in self.files)


@dataclass(frozen=True)
class Support:
    supported: bool
    reason: str


@dataclass(frozen=True)
class ScanInputs:
    """Read-only inputs an adapter may need besides the snapshot (rules, databases, schemas)."""

    semgrep_rules: Path | None = None
    osv_db: Path | None = None
    data_versions: dict[str, str] = field(default_factory=dict)
    #: M8 (TOOL-05): OSV distribution databases and the IaC rule subset.
    osv_db_os: Path | None = None
    osv_db_os_acquired: str | None = None
    semgrep_iac_rules: Path | None = None
    #: 1.2.0 (R6): when the application-dependency database snapshot was acquired (freshness check).
    osv_db_acquired: str | None = None


def facts_for(snapshot: Path, kind: str) -> TargetFacts:
    out: list[str] = []
    for dirpath, dirnames, filenames in os.walk(snapshot, followlinks=False):
        dirnames.sort()
        for f in sorted(filenames):
            full = os.path.join(dirpath, f)
            if not os.path.islink(full):
                out.append(os.path.relpath(full, snapshot))
    return TargetFacts(kind, snapshot, tuple(out))


def _rel(path: str, root: Path) -> str:
    for base in (str(root), os.path.realpath(root)):
        if path.startswith(base + os.sep):
            return path[len(base) + 1 :]
    return path


def _read_report(p: Path) -> Any:
    if not p.is_file() or p.is_symlink():
        raise ValueError("report missing")
    if p.stat().st_size > MAX_REPORT_BYTES:
        raise ValueError("report exceeds the size limit")
    return json.loads(p.read_bytes())


def _cwes(value: Any) -> tuple[str, ...]:
    items = value if isinstance(value, list) else [value] if value else []
    out: list[str] = []
    for it in items:
        m = re.match(r"\s*CWE-(\d+)", str(it))
        if m:
            out.append(f"CWE-{m.group(1)}")
        elif isinstance(it, int):
            out.append(f"CWE-{it}")
    return tuple(dict.fromkeys(out))


def common_failure(res: dict[str, Any] | None, *, timed_out: bool, cancelled: bool) -> ScanResult | None:
    """Outcomes that are decided before looking at the tool's report."""
    if cancelled:
        return ScanResult(Outcome.CANCELLED, "scan cancelled before completion")
    if timed_out:
        return ScanResult(Outcome.TIMEOUT, "scan exceeded its wall-clock limit and was terminated")
    if res is None:
        return ScanResult(Outcome.TOOL_ERROR, "worker produced no result record")
    if res.get("limit"):
        return ScanResult(Outcome.TOOL_ERROR, f"resource limit reached: {res['limit']} (output may be truncated)")
    if res.get("signal"):
        return ScanResult(Outcome.TOOL_ERROR, f"tool terminated by signal {res['signal']}")
    if res.get("escaped"):
        return ScanResult(Outcome.TOOL_ERROR, f"tool left {len(res['escaped'])} process(es) running; terminated")
    return None


class ScannerAdapterM3(ABC):
    adapter_id: str
    tool_id: str | None
    phase: str  # secrets | dependencies | sast | configuration
    discipline: str
    kinds: tuple[str, ...] = ("source_repository", "git_revision", "artifact", "container_image")
    network_disclosure: bool = False

    def supports(self, facts: TargetFacts) -> Support:
        if facts.kind not in self.kinds:
            return Support(False, f"{self.adapter_id} does not support {facts.kind} targets")
        return Support(True, "supported")

    @abstractmethod
    def request(self, tool: InstalledTool, facts: TargetFacts, job_dir: Path, inputs: ScanInputs) -> JobRequest: ...

    def prepare_scratch(self, job_dir: Path, facts: TargetFacts, inputs: ScanInputs) -> None:  # noqa: B027
        """Write SAFE-owned configuration into the job's scratch directory (before the job runs)."""

    @abstractmethod
    def interpret(self, job: Job, res: dict[str, Any], facts: TargetFacts) -> ScanResult: ...


def _scratch(job_dir: Path) -> Path:
    s = job_dir / "scratch"
    s.mkdir(parents=True, exist_ok=True, mode=0o700)
    return s


# ------------------------------------------------------------------------------------ gitleaks


class GitleaksAdapter(ScannerAdapterM3):
    adapter_id = "gitleaks"
    tool_id = "gitleaks"
    phase = "secrets"
    discipline = "secrets"
    EXIT_LEAKS = 3

    def prepare_scratch(self, job_dir: Path, facts: TargetFacts, inputs: ScanInputs) -> None:
        s = _scratch(job_dir)
        (s / "gitleaks.toml").write_text("title = 'SAFE'\n[extend]\nuseDefault = true\n")
        (s / "ignore").mkdir(exist_ok=True)
        # Gitleaks always loads <source>/.gitleaksignore (target-controlled suppression). It scans a
        # hard-linked view of the read-only snapshot without that file instead (no copying).
        view = s / "view"
        for dirpath, _dirs, files in os.walk(facts.snapshot, followlinks=False):
            rel = os.path.relpath(dirpath, facts.snapshot)
            (view / rel).mkdir(parents=True, exist_ok=True)
            for f in files:
                r = os.path.normpath(os.path.join(rel, f))
                src = os.path.join(dirpath, f)
                if r == ".gitleaksignore" or os.path.islink(src):
                    continue
                os.link(src, view / r)

    def request(self, tool: InstalledTool, facts: TargetFacts, job_dir: Path, inputs: ScanInputs) -> JobRequest:
        s = job_dir / "scratch"
        out = job_dir / "out"
        args = (
            "dir",
            str(s / "view"),
            "-c",
            str(s / "gitleaks.toml"),
            "--gitleaks-ignore-path",
            str(s / "ignore"),
            "--ignore-gitleaks-allow",
            "--redact",
            "--no-banner",
            "--no-color",
            "-f",
            "json",
            "-r",
            str(out / "report.json"),
            "--exit-code",
            str(self.EXIT_LEAKS),
            "--max-decode-depth",
            "0",
            "--log-level",
            "warn",
        )
        return JobRequest(tool=tool, args=args, snapshot=facts.snapshot, job_dir=job_dir)

    def interpret(self, job: Job, res: dict[str, Any], facts: TargetFacts) -> ScanResult:
        rc = res.get("exit_code")
        report = job.out_dir / "report.json"
        if rc not in (0, self.EXIT_LEAKS):
            return ScanResult(Outcome.TOOL_ERROR, f"gitleaks exited with {rc}", raw_files=_raw(job))
        try:
            data = _read_report(report)
            if not isinstance(data, list):
                raise ValueError("report is not a list")
        except (ValueError, OSError) as exc:
            return ScanResult(Outcome.TOOL_ERROR, f"gitleaks report unusable: {exc}", raw_files=_raw(job))
        if rc == 0 and data:
            return ScanResult(
                Outcome.TOOL_ERROR, "exit code says clean but the report lists leaks", raw_files=_raw(job)
            )
        view = job.scratch / "view"
        findings: list[RawFinding] = []
        checks: list[CheckRecord] = []
        for leak in data:
            path = _rel(str(leak.get("File", "")), view)
            line = int(leak.get("StartLine") or 0) or None
            rule = str(leak.get("RuleID", "unknown"))
            raw = {k: leak.get(k) for k in ("RuleID", "File", "StartLine", "EndLine", "Fingerprint", "Description")}
            raw["File"] = path
            raw["Fingerprint"] = f"{path}:{rule}:{line}"
            findings.append(
                RawFinding(
                    tool="gitleaks",
                    rule=rule,
                    discipline="secrets",
                    kind="scanner_observation",
                    title=f"Possible hard-coded secret ({rule})",
                    severity="high",
                    path=path,
                    start_line=line,
                    end_line=int(leak.get("EndLine") or 0) or line,
                    cwe_claimed=("CWE-798",),
                    detail={"description": str(leak.get("Description", ""))[:300], "secret": "REDACTED"},
                    raw=raw,
                )
            )
            checks.append(CheckRecord("gitleaks.detect", path, "fail", f"secret pattern {rule} at line {line}"))
        if not data:
            checks.append(
                CheckRecord("gitleaks.detect", ".", "pass", "no secret patterns detected (not proof of absence)")
            )
        excluded = [".gitleaksignore"] if ".gitleaksignore" in facts.files else []
        cov = {"files": len(facts.files), "target_config_excluded": excluded, "history_scanned": False}
        return ScanResult(
            Outcome.SUCCEEDED_FINDINGS if data else Outcome.SUCCEEDED_CLEAN,
            f"{len(data)} secret pattern(s) detected",
            findings,
            checks,
            cov,
            raw_files={"report.json": report},
        )


def _raw(job: Job) -> dict[str, Path]:
    out = {}
    for name in ("stdout", "stderr", "report.json"):
        p = job.out_dir / name
        if p.is_file():
            out[name] = p
    return out


class GitleaksHistoryAdapter(GitleaksAdapter):
    """Secrets in Git history (M7): gitleaks over SAFE's read-only history view.

    The view (``<assessment>/history``) holds every blob reachable from the pinned commit that is not in the
    current tree, extracted by SAFE through hardened Git plumbing (no target hooks, filters, textconv or
    configuration run). Gitleaks never touches the target repository: it scans a hard-linked copy of the view
    in ``dir`` mode inside the scanner sandbox. Findings name the historical path(s) of the blob.
    """

    adapter_id = "gitleaks-history"

    def _history(self, facts: TargetFacts) -> Path:
        return facts.snapshot.parent / "history"

    def prepare_scratch(self, job_dir: Path, facts: TargetFacts, inputs: ScanInputs) -> None:
        s = _scratch(job_dir)
        (s / "gitleaks.toml").write_text("title = 'SAFE'\n[extend]\nuseDefault = true\n")
        (s / "ignore").mkdir(exist_ok=True)
        view = s / "view"
        view.mkdir(exist_ok=True)
        blobs = self._history(facts) / "blobs"
        if blobs.is_dir():
            for f in sorted(os.listdir(blobs)):
                src = blobs / f
                if not src.is_symlink() and src.is_file():
                    os.link(src, view / f)

    def supports(self, facts: TargetFacts) -> Support:
        if not (self._history(facts) / "manifest.json").is_file():
            return Support(False, "no Git history view (not a repository target, or secrets not selected); NOT TESTED")
        return super().supports(facts)

    def interpret(self, job: Job, res: dict[str, Any], facts: TargetFacts) -> ScanResult:
        result = super().interpret(job, res, facts)
        try:
            manifest = json.loads((self._history(facts) / "manifest.json").read_text())
        except (OSError, ValueError):
            return ScanResult(Outcome.TOOL_ERROR, "history manifest unreadable", raw_files=_raw(job))
        names = manifest.get("blobs", {})
        out = []
        for f in result.findings:
            blob = str(f.path or "")
            hist_paths = names.get(blob) or ["(unnamed blob)"]
            out.append(
                dataclasses.replace(
                    f,
                    tool="gitleaks-history",
                    title=f"Possible secret in Git history ({f.rule}): {hist_paths[0]}",
                    path=f"history:{hist_paths[0]}@{blob[:12]}",
                    detail={**(f.detail or {}), "history_blob": blob, "history_paths": hist_paths[:20]},
                )
            )
        summary = manifest.get("summary", {})
        coverage = {**dict(result.coverage), "history": summary}
        reason = result.reason
        outcome = result.outcome
        if summary.get("truncated") and outcome in (Outcome.SUCCEEDED_CLEAN, Outcome.SUCCEEDED_FINDINGS):
            outcome = Outcome.PARTIAL
            reason = f"history view truncated at its limits: {summary.get('skipped')}"
        return dataclasses.replace(result, findings=out, coverage=coverage, outcome=outcome, reason=reason)


# ------------------------------------------------------------------------------------ osv


class OsvAdapter(ScannerAdapterM3):
    adapter_id = "osv-scanner"
    tool_id = "osv-scanner"
    phase = "dependencies"
    discipline = "sca"

    def supports(self, facts: TargetFacts) -> Support:
        base = super().supports(facts)
        if not base.supported:
            return base
        if facts.kind == "container_image":
            return Support(False, "OSV-Scanner image scanning needs a container runtime; the SBOM path covers images")
        if not facts.any_name(SCA_MANIFESTS):
            return Support(False, "no supported dependency manifest or lockfile found")
        matched = [f for f in facts.files if MANIFEST_ECOSYSTEM.get(os.path.basename(f)) in OSV_APP_ECOSYSTEMS]
        if not matched:
            # 1.2.0 (R6): only ecosystems without an offline database: NOT TESTED, never a clean result.
            return Support(
                False,
                "no offline vulnerability database for "
                + ", ".join(unmatched_manifests(facts.files))[:400]
                + "; dependencies NOT TESTED",
            )
        return Support(True, "dependency manifests present")

    def prepare_scratch(self, job_dir: Path, facts: TargetFacts, inputs: ScanInputs) -> None:
        s = _scratch(job_dir)
        (s / "osv.toml").write_text("")
        (s / "osvdb-meta.json").write_text(json.dumps({"db_acquired_at": inputs.osv_db_acquired}, sort_keys=True))
        if inputs.osv_db is None:
            return
        src = inputs.osv_db / "content" / "osv-scanner"
        for eco in sorted(os.listdir(src)):
            d = s / "osvdb" / "osv-scalibr" / eco
            d.mkdir(parents=True, exist_ok=True)
            os.symlink(src / eco / "all.zip", d / "all.zip")

    def request(self, tool: InstalledTool, facts: TargetFacts, job_dir: Path, inputs: ScanInputs) -> JobRequest:
        s = job_dir / "scratch"
        out = job_dir / "out"
        args = (
            "scan",
            "source",
            "-r",
            "--offline",
            "--offline-vulnerabilities",
            "--no-ignore",
            "--config",
            str(s / "osv.toml"),
            "--format",
            "json",
            "--output-file",
            str(out / "report.json"),
            str(facts.snapshot),
        )
        reads = (inputs.osv_db,) if inputs.osv_db else ()
        return JobRequest(
            tool=tool,
            args=args,
            snapshot=facts.snapshot,
            job_dir=job_dir,
            read_paths=reads,
            env={"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": str(s / "osvdb")},
            list_ancestors=True,
        )

    def interpret(self, job: Job, res: dict[str, Any], facts: TargetFacts) -> ScanResult:
        """Application dependencies: the report, then the database freshness check (R6).

        A database snapshot older than ``OSV_DB_STALE_DAYS`` (or of unknown age) can miss recent advisories, so a scan
        against it is ``partial``, never a clean or complete result.
        """
        base = self._report(job, res, facts)
        unmatched = unmatched_manifests(facts.files)
        stderr_file = job.out_dir / "stderr"
        stderr = stderr_file.read_text("utf-8", "replace")[-4000:] if stderr_file.is_file() else ""
        if base.outcome is Outcome.TOOL_ERROR and "could not load db for" in stderr:
            return dataclasses.replace(
                base,
                reason="scan aborted: no offline vulnerability database for "
                + (", ".join(unmatched) or "an ecosystem in the snapshot")[:300]
                + "; dependencies NOT TESTED",
            )
        if base.outcome not in (Outcome.SUCCEEDED_CLEAN, Outcome.SUCCEEDED_FINDINGS):
            return base
        if unmatched:
            # Manifests of ecosystems without an offline database were not matched: never a complete result (R6).
            base = dataclasses.replace(
                base,
                outcome=Outcome.PARTIAL,
                reason=f"{base.reason}; not matched (no offline database): {', '.join(unmatched)}"[:500],
                coverage={**dict(base.coverage), "unmatched_manifests": unmatched},
            )
        meta_file = job.scratch / "osvdb-meta.json"
        acquired = json.loads(meta_file.read_text()).get("db_acquired_at") if meta_file.is_file() else None
        age = db_age_days(acquired)
        coverage = {**dict(base.coverage), "db_acquired_at": acquired, "db_age_days": age}
        if age is None or age > OSV_DB_STALE_DAYS:
            return dataclasses.replace(
                base,
                outcome=Outcome.PARTIAL,
                reason=f"{base.reason}; OSV database is stale ({age} days; limit {OSV_DB_STALE_DAYS}): "
                "recent advisories may be missing (refresh with `safe tools install osv-db`)",
                coverage=coverage,
            )
        return dataclasses.replace(base, coverage=coverage)

    def _report(self, job: Job, res: dict[str, Any], facts: TargetFacts) -> ScanResult:
        rc = res.get("exit_code")
        report = job.out_dir / "report.json"
        stderr = (
            (job.out_dir / "stderr").read_text("utf-8", "replace")[-4000:] if (job.out_dir / "stderr").is_file() else ""
        )
        if rc == 128 and "No package sources found" in stderr:
            return ScanResult(
                Outcome.UNSUPPORTED, "no package sources found", coverage={"packages": 0}, raw_files=_raw(job)
            )
        if rc not in (0, 1):
            return ScanResult(Outcome.TOOL_ERROR, f"osv-scanner exited with {rc}", raw_files=_raw(job))
        try:
            data = _read_report(report)
            results = data["results"] if isinstance(data, dict) else None
            if not isinstance(results, list):
                raise ValueError("no results array")
        except (ValueError, OSError, KeyError) as exc:
            return ScanResult(Outcome.TOOL_ERROR, f"osv-scanner report unusable: {exc}", raw_files=_raw(job))
        findings: list[RawFinding] = []
        checks: list[CheckRecord] = []
        packages = 0
        for r in results:
            src = _rel(str((r.get("source") or {}).get("path", "")), facts.snapshot)
            for p in r.get("packages") or []:
                packages += 1
                pkg = p.get("package") or {}
                name, ver, eco = str(pkg.get("name")), str(pkg.get("version")), str(pkg.get("ecosystem"))
                vulns = p.get("vulnerabilities") or []
                for v in vulns:
                    vid = str(v.get("id"))
                    aliases = [str(a) for a in v.get("aliases") or []]
                    cves = tuple(sorted({a for a in [vid, *aliases] if re.fullmatch(r"CVE-\d{4}-\d{4,}", a)}))
                    vectors = tuple(
                        (str(s.get("type")), str(s.get("score")))
                        for s in v.get("severity") or []
                        if str(s.get("type")) in ("CVSS_V4", "CVSS_V3")
                    )
                    dbs = v.get("database_specific") or {}
                    sev = str(dbs.get("severity") or "").lower()
                    severity = {
                        "critical": "critical",
                        "high": "high",
                        "moderate": "medium",
                        "medium": "medium",
                        "low": "low",
                    }.get(sev, "medium")
                    findings.append(
                        RawFinding(
                            tool="osv-scanner",
                            rule=vid,
                            discipline="sca",
                            kind="suspected_vulnerability",
                            title=f"{name} {ver}: {str(v.get('summary') or vid)[:160]}",
                            severity=severity,
                            path=src,
                            cwe_claimed=_cwes(dbs.get("cwe_ids")),
                            cve=cves,
                            advisories=tuple(sorted({vid, *aliases})),
                            cvss_vectors=vectors,
                            detail={"package": name, "version": ver, "ecosystem": eco, "fixed": _fixed(v, name)},
                            raw={"id": vid, "aliases": aliases, "package": name, "version": ver, "source": src},
                        )
                    )
                if vulns:
                    checks.append(
                        CheckRecord(
                            "osv.scan", src, "fail", f"{name} {ver}: {len(vulns)} known vulnerability record(s)"
                        )
                    )
        if not findings:
            checks.append(
                CheckRecord("osv.scan", ".", "pass", "no known vulnerabilities in the offline database snapshot")
            )
        cov = {
            "packages": packages,
            "sources": sorted({_rel(str((r.get("source") or {}).get("path", "")), facts.snapshot) for r in results}),
        }
        return ScanResult(
            Outcome.SUCCEEDED_FINDINGS if findings else Outcome.SUCCEEDED_CLEAN,
            f"{len(findings)} vulnerability match(es) in {packages} package(s)",
            findings,
            checks,
            cov,
            raw_files={"report.json": report},
        )


def _fixed(v: dict[str, Any], name: str) -> list[str]:
    out: list[str] = []
    for aff in v.get("affected") or []:
        if str((aff.get("package") or {}).get("name", "")).lower() != name.lower():
            continue
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                if "fixed" in ev:
                    out.append(str(ev["fixed"]))
    return sorted(set(out))[:5]


# ------------------------------------------------------------------------------------ syft


class SyftAdapter(ScannerAdapterM3):
    adapter_id = "syft"
    tool_id = "syft"
    phase = "dependencies"
    discipline = "sbom"

    def prepare_scratch(self, job_dir: Path, facts: TargetFacts, inputs: ScanInputs) -> None:
        (_scratch(job_dir) / "syft.yaml").write_text("check-for-app-update: false\n")

    def request(self, tool: InstalledTool, facts: TargetFacts, job_dir: Path, inputs: ScanInputs) -> JobRequest:
        source = f"oci-dir:{facts.snapshot}" if facts.kind == "container_image" else f"dir:{facts.snapshot}"
        args = (
            "scan",
            source,
            "-c",
            str(job_dir / "scratch" / "syft.yaml"),
            "-o",
            f"cyclonedx-json@1.7={job_dir / 'out' / 'sbom.cdx.json'}",
            "-q",
        )
        return JobRequest(
            tool=tool,
            args=args,
            snapshot=facts.snapshot,
            job_dir=job_dir,
            env={"SYFT_CHECK_FOR_APP_UPDATE": "false"},
            list_ancestors=True,
        )

    def interpret(self, job: Job, res: dict[str, Any], facts: TargetFacts) -> ScanResult:
        rc = res.get("exit_code")
        sbom = job.out_dir / "sbom.cdx.json"
        if rc != 0:
            return ScanResult(Outcome.TOOL_ERROR, f"syft exited with {rc}", raw_files=_raw(job))
        try:
            data = _read_report(sbom)
            if data.get("bomFormat") != "CycloneDX" or data.get("specVersion") != "1.7":
                raise ValueError("not a CycloneDX 1.7 document")
        except (ValueError, OSError, AttributeError) as exc:
            return ScanResult(Outcome.TOOL_ERROR, f"SBOM unusable: {exc}", raw_files=_raw(job))
        comps = data.get("components") or []
        return ScanResult(
            Outcome.SUCCEEDED_CLEAN,
            f"SBOM with {len(comps)} component(s)",
            coverage={"components": len(comps), "spec_version": "1.7"},
            artifacts={"sbom": sbom},
            raw_files={"sbom.cdx.json": sbom},
        )


# ------------------------------------------------------------------------------------ shellcheck


class ShellcheckAdapter(ScannerAdapterM3):
    adapter_id = "shellcheck"
    tool_id = "shellcheck"
    phase = "sast"
    discipline = "sast"

    def _scripts(self, facts: TargetFacts) -> list[str]:
        return [f for f in facts.files if f.endswith(SHELL_SUFFIXES)][:2000]

    def supports(self, facts: TargetFacts) -> Support:
        base = super().supports(facts)
        if not base.supported:
            return base
        return (
            Support(True, "shell scripts present") if self._scripts(facts) else Support(False, "no shell scripts found")
        )

    def request(self, tool: InstalledTool, facts: TargetFacts, job_dir: Path, inputs: ScanInputs) -> JobRequest:
        files = tuple(str(facts.snapshot / f) for f in self._scripts(facts))
        return JobRequest(
            tool=tool, args=("--norc", "-f", "json1", "-S", "style", *files), snapshot=facts.snapshot, job_dir=job_dir
        )

    def interpret(self, job: Job, res: dict[str, Any], facts: TargetFacts) -> ScanResult:
        rc = res.get("exit_code")
        if rc not in (0, 1):
            return ScanResult(Outcome.TOOL_ERROR, f"shellcheck exited with {rc}", raw_files=_raw(job))
        try:
            data = _read_report(job.out_dir / "stdout")
            comments = data["comments"]
            if not isinstance(comments, list):
                raise ValueError("no comments array")
        except (ValueError, OSError, KeyError, TypeError) as exc:
            return ScanResult(Outcome.TOOL_ERROR, f"shellcheck output unusable: {exc}", raw_files=_raw(job))
        if rc == 0 and comments:
            return ScanResult(
                Outcome.TOOL_ERROR, "exit code says clean but diagnostics were reported", raw_files=_raw(job)
            )
        findings: list[RawFinding] = []
        checks: list[CheckRecord] = []
        sev = {"error": "medium", "warning": "low", "info": "info", "style": "info"}
        for c in comments:
            path = _rel(str(c.get("file", "")), facts.snapshot)
            code = int(c.get("code", 0))
            findings.append(
                RawFinding(
                    tool="shellcheck",
                    rule=f"SC{code}",
                    discipline="sast",
                    kind="scanner_observation",
                    title=f"SC{code}: {str(c.get('message', ''))[:160]}",
                    severity=sev.get(str(c.get("level")), "info"),
                    path=path,
                    start_line=int(c.get("line") or 0) or None,
                    end_line=int(c.get("endLine") or 0) or None,
                    raw={k: c.get(k) for k in ("file", "line", "endLine", "column", "level", "code", "message")}
                    | {"file": path},
                )
            )
            if code in SHELLCHECK_QUOTING:
                checks.append(CheckRecord("shellcheck.quoting", path, "fail", f"SC{code} at line {c.get('line')}"))
        scripts = self._scripts(facts)
        flagged = {c.path for c in checks}
        checks += [
            CheckRecord("shellcheck.quoting", s, "pass", "no unquoted-expansion diagnostics")
            for s in scripts
            if s not in flagged
        ]
        return ScanResult(
            Outcome.SUCCEEDED_FINDINGS if findings else Outcome.SUCCEEDED_CLEAN,
            f"{len(findings)} diagnostic(s) in {len(scripts)} script(s)",
            findings,
            checks,
            {
                "scripts": len(scripts),
                "rc_files_ignored": sorted(f for f in facts.files if f.endswith(".shellcheckrc")),
            },
            raw_files={"stdout.json": job.out_dir / "stdout"},
        )


# ------------------------------------------------------------------------------------ semgrep


def safe_rules_dir() -> Path:
    return Path(str(resources.files("safe_framework.scanners") / "rules"))


_RULE_ROOTS = (".content.", ".rules_iac.", ".scanners.rules.")


def normalize_rule_id(check_id: str) -> str:
    """Semgrep prefixes rule ids with the dotted path of the rule directory (which includes the local home
    directory and username). Keep only the rule's own id below SAFE's rule roots (M8 self-assessment fix)."""
    for root in _RULE_ROOTS:
        if root in check_id:
            return check_id.rsplit(root, 1)[1]
    return check_id


class SemgrepAdapter(ScannerAdapterM3):
    adapter_id = "semgrep"
    tool_id = "semgrep"
    phase = "sast"
    discipline = "sast"
    COMMUNITY = ("python", "javascript", "bash")

    def request(self, tool: InstalledTool, facts: TargetFacts, job_dir: Path, inputs: ScanInputs) -> JobRequest:
        configs: list[str] = ["--config", str(safe_rules_dir())]
        reads: list[Path] = [safe_rules_dir(), Path("/private/etc/ssl/cert.pem")]
        if inputs.semgrep_rules is not None:
            for sub in self.COMMUNITY:
                d = inputs.semgrep_rules / "content" / sub
                if d.is_dir():
                    configs += ["--config", str(d)]
            reads.append(inputs.semgrep_rules)
        args = (
            "scan",
            *configs,
            "--metrics=off",
            "--disable-version-check",
            "--disable-nosem",
            "--no-git-ignore",
            "--x-ignore-semgrepignore-files",
            "--oss-only",
            "--json-output",
            str(job_dir / "out" / "report.json"),
            "--quiet",
            "-j",
            "2",
            "--timeout",
            "30",
            "--max-target-bytes",
            "2000000",
            str(facts.snapshot),
        )
        return JobRequest(
            tool=tool,
            args=args,
            snapshot=facts.snapshot,
            job_dir=job_dir,
            read_paths=tuple(reads),
            env={
                "SEMGREP_SEND_METRICS": "off",
                "SEMGREP_ENABLE_VERSION_CHECK": "0",
                "SSL_CERT_FILE": "/private/etc/ssl/cert.pem",
            },
            extra_exec=(Path("/usr/bin/uname"),),
            limits=Limits(cpu_seconds=1800),
        )

    def interpret(self, job: Job, res: dict[str, Any], facts: TargetFacts) -> ScanResult:
        rc = res.get("exit_code")
        report = job.out_dir / "report.json"
        if rc not in (0, 1):
            return ScanResult(Outcome.TOOL_ERROR, f"semgrep exited with {rc}", raw_files=_raw(job))
        try:
            data = _read_report(report)
            results = data["results"]
            if not isinstance(results, list):
                raise ValueError("no results array")
        except (ValueError, OSError, KeyError, TypeError) as exc:
            return ScanResult(Outcome.TOOL_ERROR, f"semgrep report unusable: {exc}", raw_files=_raw(job))
        errors = data.get("errors") or []
        scanned = (data.get("paths") or {}).get("scanned") or []
        findings: list[RawFinding] = []
        checks: list[CheckRecord] = []
        sev = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
        fired: set[str] = set()
        not_reported: dict[str, int] = {}
        for r in results:
            extra = r.get("extra") or {}
            meta = extra.get("metadata") or {}
            safe_rule = meta.get("safe_rule")
            rule = str(safe_rule or normalize_rule_id(str(r.get("check_id", "unknown"))))
            if not safe_rule:
                category = str(meta.get("category") or "").strip().strip("'\"").lower()
                if category in NON_SECURITY_CATEGORIES:
                    # 1.2.0 improvement cycle: SAFE reports security-category rules only; best-practice, correctness,
                    # performance and similar results are counted in the run's coverage, never silently dropped.
                    not_reported[f"category:{category}"] = not_reported.get(f"category:{category}", 0) + 1
                    continue
                if rule in REPLACED_COMMUNITY_RULES:
                    not_reported[f"replaced:{rule}"] = not_reported.get(f"replaced:{rule}", 0) + 1
                    continue
            path = _rel(str(r.get("path", "")), facts.snapshot)
            line = int((r.get("start") or {}).get("line") or 0) or None
            findings.append(
                RawFinding(
                    tool="semgrep",
                    rule=rule,
                    discipline="sast",
                    kind="scanner_observation",
                    title=str(extra.get("message", rule)).split("\n")[0][:200],
                    severity=sev.get(str(extra.get("severity")), "medium"),
                    path=path,
                    start_line=line,
                    end_line=int((r.get("end") or {}).get("line") or 0) or line,
                    cwe_claimed=_cwes(meta.get("cwe")),
                    detail={"rule_source": "safe" if safe_rule else "semgrep-community"},
                    raw={
                        "check_id": r.get("check_id"),
                        "path": path,
                        "start": r.get("start"),
                        "end": r.get("end"),
                        "severity": extra.get("severity"),
                    },
                )
            )
            if safe_rule:
                fired.add(str(safe_rule))
                checks.append(CheckRecord(f"semgrep.{safe_rule}", path, "fail", f"match at line {line}"))
        for rid in _safe_rule_ids():
            if rid not in fired:
                checks.append(
                    CheckRecord(f"semgrep.{rid}", ".", "pass", "no matches (heuristic rule; not proof of absence)")
                )
        outcome = Outcome.PARTIAL if errors else (Outcome.SUCCEEDED_FINDINGS if findings else Outcome.SUCCEEDED_CLEAN)
        if not scanned:
            outcome, reason = Outcome.TOOL_ERROR, "semgrep reports that no files were scanned"
        else:
            reason = f"{len(findings)} match(es) in {len(scanned)} scanned file(s)" + (
                f"; {len(errors)} error(s) (partial)" if errors else ""
            )
        cov = {
            "files_scanned": len(scanned),
            # 1.2.0 (R4): scanned files per language with SAFE SAST rules, so requirement verification never treats a
            # clean scan of a language without rules as evidence.
            "languages_scanned": sast_languages(str(p) for p in scanned),
            "errors": [str(e.get("message", ""))[:200].replace(str(facts.snapshot), "<snapshot>") for e in errors[:20]],
            "skipped": len((data.get("paths") or {}).get("skipped") or []),
            "not_reported": dict(sorted(not_reported.items())),
        }
        return ScanResult(outcome, reason, findings, checks, cov, raw_files={"report.json": report})


#: Community rule categories SAFE does not report (1.2.0 improvement cycle, R7 v1 finding T3): they describe
#: maintainability, performance, operational best practice or correctness, not security weaknesses. Results of these
#: rules are counted per category in the scanner run's ``coverage.not_reported``. Rules without a category are kept.
NON_SECURITY_CATEGORIES = frozenset(
    {"best-practice", "correctness", "maintainability", "performance", "compatibility", "caching", "portability"}
)

#: Pinned community rules replaced by more precise SAFE rules (1.2.0 improvement cycle; R7 v1 false positives). Their
#: results are counted in ``coverage.not_reported``; the replacement covers the same weakness class:
#: * the Kubernetes root-container rule ignores a pod-level ``runAsNonRoot: true`` that containers inherit
#:   (replaced by safe.kubernetes.container-may-run-as-root and safe.kubernetes.run-as-root-user);
#: * the bracket-notation "object injection" audit rule fires on every computed property read, such as
#:   ``process.env[name]`` or an array index (replaced by safe.javascript.prototype-pollution-assignment, which follows
#:   request data into a computed property write or a deep merge).
REPLACED_COMMUNITY_RULES = frozenset(
    {
        "yaml.kubernetes.security.run-as-non-root",
        "javascript.lang.security.audit.detect-bracket-object-injection",
    }
)


#: Languages for which SAFE runs SAST rules (Semgrep community rules for Python, JavaScript/TypeScript and Bash; SAFE
#: rules for Swift and Objective-C). Bandit adds Python. Other languages are not analyzed by SAST in this profile.
SAST_LANGUAGE_SUFFIXES: dict[str, tuple[str, ...]] = {
    "python": (".py",),
    "javascript": (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"),
    "bash": (".sh", ".bash"),
    "swift": (".swift",),
    "objective-c": (".m", ".mm"),
}


def sast_languages(paths: Iterable[str]) -> dict[str, int]:
    """Count scanned files per SAST-supported language (by suffix); every language key is always present."""
    out = dict.fromkeys(SAST_LANGUAGE_SUFFIXES, 0)
    for p in paths:
        low = p.lower()
        for lang, suffixes in SAST_LANGUAGE_SUFFIXES.items():
            if low.endswith(suffixes):
                out[lang] += 1
                break
    return out


def _safe_rule_ids() -> list[str]:
    import yaml

    ids: list[str] = []
    for f in sorted(safe_rules_dir().glob("*.yaml")):
        ids += [str(r["id"]) for r in yaml.safe_load(f.read_text(encoding="utf-8"))["rules"]]
    return ids


# ------------------------------------------------------------------------------------ bandit


class BanditAdapter(ScannerAdapterM3):
    adapter_id = "bandit"
    tool_id = "bandit"
    phase = "sast"
    discipline = "sast"

    def supports(self, facts: TargetFacts) -> Support:
        base = super().supports(facts)
        if not base.supported:
            return base
        return (
            Support(True, "Python files present")
            if facts.any_suffix((".py",))
            else Support(False, "no Python files found")
        )

    def prepare_scratch(self, job_dir: Path, facts: TargetFacts, inputs: ScanInputs) -> None:
        s = _scratch(job_dir)
        (s / "bandit.yaml").write_text("{}\n")
        (s / "bandit.ini").write_text("[bandit]\n")

    def request(self, tool: InstalledTool, facts: TargetFacts, job_dir: Path, inputs: ScanInputs) -> JobRequest:
        s = job_dir / "scratch"
        args = (
            "-r",
            str(facts.snapshot),
            "-f",
            "json",
            "-o",
            str(job_dir / "out" / "report.json"),
            "--ignore-nosec",
            "-c",
            str(s / "bandit.yaml"),
            "--ini",
            str(s / "bandit.ini"),
            "-q",
        )
        return JobRequest(tool=tool, args=args, snapshot=facts.snapshot, job_dir=job_dir)

    def interpret(self, job: Job, res: dict[str, Any], facts: TargetFacts) -> ScanResult:
        rc = res.get("exit_code")
        report = job.out_dir / "report.json"
        if rc not in (0, 1):
            return ScanResult(Outcome.TOOL_ERROR, f"bandit exited with {rc}", raw_files=_raw(job))
        try:
            data = _read_report(report)
            results = data["results"]
            if not isinstance(results, list):
                raise ValueError("no results array")
        except (ValueError, OSError, KeyError, TypeError) as exc:
            return ScanResult(Outcome.TOOL_ERROR, f"bandit report unusable: {exc}", raw_files=_raw(job))
        sev = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
        findings = [
            RawFinding(
                tool="bandit",
                rule=str(r.get("test_id")),
                discipline="sast",
                kind="scanner_observation",
                title=f"{r.get('test_id')} {r.get('test_name')}: {str(r.get('issue_text', ''))[:160]}",
                severity=sev.get(str(r.get("issue_severity")), "low"),
                path=_rel(str(r.get("filename", "")), facts.snapshot),
                start_line=int(r.get("line_number") or 0) or None,
                cwe_claimed=_cwes((r.get("issue_cwe") or {}).get("id")),
                detail={"confidence": r.get("issue_confidence")},
                raw={k: r.get(k) for k in ("test_id", "line_number", "issue_severity", "issue_confidence")}
                | {"filename": _rel(str(r.get("filename", "")), facts.snapshot)},
            )
            for r in results
        ]
        findings, folded = fold_import_notices(findings)
        errors = data.get("errors") or []
        outcome = Outcome.PARTIAL if errors else (Outcome.SUCCEEDED_FINDINGS if findings else Outcome.SUCCEEDED_CLEAN)
        return ScanResult(
            outcome,
            f"{len(findings)} issue(s)" + (f"; {len(errors)} file error(s)" if errors else ""),
            findings,
            [],
            {"errors": len(errors), "import_notices_folded": folded},
            raw_files={"report.json": report},
        )


#: Bandit's import-blacklist tests (B401–B415) report that a module is imported, not that it is misused.
_BANDIT_IMPORT_NOTICE = re.compile(r"^B4(0[1-9]|1[0-5])$")


def fold_import_notices(findings: list[RawFinding]) -> tuple[list[RawFinding], int]:
    """Native deduplication (1.2.0 improvement cycle, R7 v1 finding T3): an import notice in a file where Bandit also
    reports a call-level weakness of the same CWE adds nothing; it is folded into that finding (recorded in its
    ``detail.import_notices``) instead of standing as a separate finding. An import notice without such a call-level
    finding is kept unchanged."""
    calls = [f for f in findings if not _BANDIT_IMPORT_NOTICE.match(f.rule)]
    notes: dict[int, list[str]] = {}
    kept: list[RawFinding] = []
    for f in findings:
        if _BANDIT_IMPORT_NOTICE.match(f.rule):
            target = next(
                (i for i, c in enumerate(calls) if c.path == f.path and set(c.cwe_claimed) & set(f.cwe_claimed)),
                None,
            )
            if target is not None:
                notes.setdefault(target, []).append(f"{f.rule} at line {f.start_line}")
                continue
        kept.append(f)
    if not notes:
        return kept, 0
    index = {id(c): i for i, c in enumerate(calls)}
    out = [
        dataclasses.replace(f, detail={**dict(f.detail), "import_notices": notes[index[id(f)]]})
        if id(f) in index and index[id(f)] in notes
        else f
        for f in kept
    ]
    return out, sum(len(v) for v in notes.values())


# ------------------------------------------------------------------------------------ SAFE native


class NativeChecksAdapter(ScannerAdapterM3):
    """SAFE's own macOS/shell/launchd checks, run in the sandbox by the pinned interpreter."""

    adapter_id = "safe-native"
    tool_id = None
    phase = "configuration"
    discipline = "configuration"

    def request(self, tool: InstalledTool, facts: TargetFacts, job_dir: Path, inputs: ScanInputs) -> JobRequest:
        script = Path(str(resources.files("safe_framework.scanners") / "native_checks.py"))
        mode = "artifact" if facts.kind == "artifact" else "source"
        return JobRequest(
            tool=tool,
            args=(str(script), str(facts.snapshot), mode, str(job_dir / "out" / "checks.jsonl")),
            snapshot=facts.snapshot,
            job_dir=job_dir,
            read_paths=(script.parent,),
            extra_exec=(Path("/usr/bin/codesign"),),
        )

    def interpret(self, job: Job, res: dict[str, Any], facts: TargetFacts) -> ScanResult:
        rc = res.get("exit_code")
        out = job.out_dir / "checks.jsonl"
        if rc != 0:
            return ScanResult(Outcome.TOOL_ERROR, f"native checks exited with {rc}", raw_files=_raw(job))
        try:
            if out.stat().st_size > MAX_REPORT_BYTES:
                raise ValueError("output too large")
            recs = [json.loads(line) for line in out.read_text("utf-8").splitlines() if line.strip()]
        except (ValueError, OSError) as exc:
            return ScanResult(Outcome.TOOL_ERROR, f"native check output unusable: {exc}", raw_files=_raw(job))
        if not recs or recs[-1].get("check") != "safe.native.summary":
            return ScanResult(
                Outcome.TOOL_ERROR, "native checks did not complete (no summary record)", raw_files=_raw(job)
            )
        checks = [
            CheckRecord(str(r["check"]), str(r["path"]), str(r["outcome"]), str(r["detail"]), dict(r.get("data") or {}))
            for r in recs
            if not str(r.get("check", "")).startswith("safe.native.")
        ]
        findings = [
            RawFinding(
                tool="safe-native",
                rule=c.check_id,
                discipline="configuration",
                kind="source_confirmed",
                title=f"{c.check_id}: {c.detail}",
                severity=NATIVE_SEVERITY.get(c.check_id, "medium"),
                path=c.path,
                start_line=c.data.get("line") if isinstance(c.data.get("line"), int) else None,
                cwe_claimed=NATIVE_CWE.get(c.check_id, ()),
                detail=c.data,
                raw={"check": c.check_id, "path": c.path, "detail": c.detail},
            )
            for c in checks
            if c.outcome == "fail"
        ]
        summary = recs[-1].get("data") or {}
        return ScanResult(
            Outcome.SUCCEEDED_FINDINGS if findings else Outcome.SUCCEEDED_CLEAN,
            f"{len(checks)} check record(s), {len(findings)} failing",
            findings,
            checks,
            {
                "files_scanned": summary.get("files_scanned"),
                "mode": "artifact" if facts.kind == "artifact" else "source",
            },
            raw_files={"checks.jsonl": out},
        )


NATIVE_SEVERITY = {
    "macos.infoplist.ats": "high",
    "macos.entitlements.debuggable": "high",
    "macos.entitlements.runtime_exceptions": "medium",
    "macos.codesign.hardened_runtime": "medium",
    "macos.codesign.verify": "high",
    "macos.codesign.stapled_ticket": "low",
    "macos.infoplist.update_feed": "high",
    "safe.launchd.program": "high",
    "safe.launchd.environment": "high",
    "safe.launchd.privilege": "medium",
    "safe.shell.strict_mode": "low",
    "safe.shell.suppressions": "info",
}
#: SAFE-authored relations for configuration findings (validated against the pinned CWE release).
NATIVE_CWE: dict[str, tuple[str, ...]] = {
    "macos.infoplist.ats": ("CWE-319",),
    "macos.entitlements.debuggable": ("CWE-489",),
    "macos.entitlements.runtime_exceptions": ("CWE-427",),
    "macos.infoplist.update_feed": ("CWE-494",),
    "safe.launchd.program": ("CWE-78",),
    "safe.launchd.environment": ("CWE-427",),
    "safe.launchd.privilege": ("CWE-250",),
    "safe.launchd.output_paths": ("CWE-379",),
    "safe.launchd.trigger_paths": ("CWE-732",),
    "safe.launchd.restart": ("CWE-770",),
    "safe.shell.strict_mode": ("CWE-252",),
}


# ------------------------------------------------------------------------------------ OS packages / images (M8)
OSV_DB_STALE_DAYS = 7


def db_age_days(acquired: object) -> int | None:
    """Whole days since an ISO-8601 acquisition time; None when unknown or unparseable (treated as stale)."""
    import datetime as _dt

    if not acquired:
        return None
    try:
        when = _dt.datetime.fromisoformat(str(acquired).replace("Z", "+00:00"))
    except ValueError:
        return None
    if when.tzinfo is None:
        return None
    return max(0, (_dt.datetime.now(_dt.UTC) - when).days)


IAC_NAMES = re.compile(
    r"(^|/)(Dockerfile[^/]*|[^/]*\.dockerfile|(docker-)?compose[^/]*\.ya?ml|[^/]*\.tf|[^/]*\.ya?ml)$", re.IGNORECASE
)


class OsvOsAdapter(OsvAdapter):
    """Distribution-package and container-image vulnerabilities (TOOL-05).

    SAFE inventories APK/dpkg databases from the snapshot (a root filesystem tree or an OCI image layout) into
    a CycloneDX SBOM keyed by source package (:mod:`safe_framework.scanners.ospkg`); the pinned OSV-Scanner
    matches it offline against SAFE's OSV distribution databases inside the sandbox. A database older than
    ``OSV_DB_STALE_DAYS`` gives ``partial`` (stale), never a clean result. Image configs add runtime checks.
    """

    adapter_id = "osv-os"
    discipline = "os_packages"

    def supports(self, facts: TargetFacts) -> Support:
        from safe_framework.scanners import ospkg

        if not ospkg.present(facts.snapshot):
            return Support(False, "no OS package database or OCI image layout in the snapshot; NOT TESTED")
        return Support(True, "OS package inventory available")

    def prepare_scratch(self, job_dir: Path, facts: TargetFacts, inputs: ScanInputs) -> None:
        from safe_framework.scanners import ospkg

        s = _scratch(job_dir)
        (s / "osv.toml").write_text("")
        inv = ospkg.collect(facts.snapshot)
        (s / "sbom.cdx.json").write_text(json.dumps(ospkg.cyclonedx(inv), sort_keys=True))
        meta = {
            "origin": inv.origin,
            "distro": inv.distro_id,
            "distro_version": inv.distro_version,
            "packages": len(inv.packages),
            "source_packages": len({p.source for p in inv.packages}),
            "supported": inv.supported,
            "notes": inv.notes,
            "unsupported": inv.unsupported,
            "image_checks": ospkg.image_checks(inv.image_config),
            "db_acquired_at": inputs.osv_db_os_acquired,
        }
        (s / "ospkg.json").write_text(json.dumps(meta, sort_keys=True))
        if inputs.osv_db_os is None:
            return
        src = inputs.osv_db_os / "content" / "osv-scanner"
        for eco in sorted(os.listdir(src)):
            d = s / "osvdb" / "osv-scalibr" / eco
            d.mkdir(parents=True, exist_ok=True)
            os.symlink(src / eco / "all.zip", d / "all.zip")

    def request(self, tool: InstalledTool, facts: TargetFacts, job_dir: Path, inputs: ScanInputs) -> JobRequest:
        s = job_dir / "scratch"
        args = (
            "scan",
            "source",
            "--offline",
            "--offline-vulnerabilities",
            "--config",
            str(s / "osv.toml"),
            "-L",
            str(s / "sbom.cdx.json"),
            "--format",
            "json",
            "--output-file",
            str(job_dir / "out" / "report.json"),
        )
        # The tool reads only SAFE's SBOM (scratch) and the database, never the target snapshot itself.
        return JobRequest(
            tool=tool,
            args=args,
            snapshot=s,
            job_dir=job_dir,
            read_paths=(inputs.osv_db_os,) if inputs.osv_db_os else (),
            env={"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": str(s / "osvdb")},
            list_ancestors=True,
        )

    def interpret(self, job: Job, res: dict[str, Any], facts: TargetFacts) -> ScanResult:
        meta = json.loads((job.scratch / "ospkg.json").read_text())
        category = "container_image" if meta["origin"] == "oci-image" else "os_packages"
        label = f"{meta['distro'] or 'unknown'} {meta['distro_version'] or ''}".strip()
        if not meta["supported"]:
            reason = "; ".join(meta["unsupported"] + meta["notes"]) or "no supported OS packages found"
            return ScanResult(Outcome.UNSUPPORTED, reason[:500], coverage=meta, raw_files=_raw(job))
        base = self._report(job, res, facts)
        findings = []
        for f in base.findings:
            d = dict(f.detail)
            # distribution advisories embed the CVE in their id (ALPINE-CVE-…, DEBIAN-CVE-…, UBUNTU-CVE-…)
            cves = tuple(sorted({*f.cve, *re.findall(r"CVE-\d{4}-\d{4,}", " ".join((f.rule, *f.advisories)))}))
            findings.append(
                dataclasses.replace(
                    f,
                    cve=cves,
                    tool="osv-os",
                    discipline=category,
                    title=f"[{label}] {f.title}"[:240],
                    path=f"{category}:{label}:{d.get('package')}",
                    detail={**d, "category": category, "distribution": label},
                )
            )
        checks = [
            CheckRecord(
                "osv.os-scan",
                category,
                "fail" if findings else "pass",
                f"{len(findings)} known vulnerability record(s) in {meta['source_packages']} source package(s)",
            )
        ]
        for c in meta["image_checks"]:
            checks.append(CheckRecord(c["check"], "image-config", c["outcome"], c["detail"]))
            if c["outcome"] == "fail":
                findings.append(
                    RawFinding(
                        tool="osv-os",
                        rule=c["check"],
                        discipline="container_config",
                        kind="source_confirmed",
                        title=f"Image configuration: {c['detail']}"[:240],
                        severity=c["severity"],
                        path="image-config",
                        detail={"category": "container_runtime_configuration"},
                    )
                )
        outcome, reason = base.outcome, base.reason
        if base.outcome in (Outcome.SUCCEEDED_CLEAN, Outcome.SUCCEEDED_FINDINGS):
            outcome = Outcome.SUCCEEDED_FINDINGS if findings else Outcome.SUCCEEDED_CLEAN
            age = db_age_days(meta.get("db_acquired_at"))
            if age is None or age > OSV_DB_STALE_DAYS:
                outcome, reason = (
                    Outcome.PARTIAL,
                    f"OSV distribution database is stale ({age} days; limit {OSV_DB_STALE_DAYS})",
                )
            elif meta["notes"] or meta["unsupported"]:
                outcome, reason = Outcome.PARTIAL, "; ".join(meta["notes"] + meta["unsupported"])[:500]
        coverage = {**dict(base.coverage), "os_inventory": meta}
        return dataclasses.replace(
            base, outcome=outcome, reason=reason, findings=findings, checks=checks, coverage=coverage
        )


class SemgrepIacAdapter(SemgrepAdapter):
    """Dockerfile, Compose, Kubernetes and Terraform configuration (TOOL-05) with the pinned community IaC rules."""

    adapter_id = "semgrep-iac"
    phase = "configuration"
    discipline = "iac_config"

    def supports(self, facts: TargetFacts) -> Support:
        if not any(IAC_NAMES.search(p) for p in facts.files):
            return Support(False, "no Dockerfile, Compose, Kubernetes or Terraform files; NOT TESTED")
        return Support(True, "infrastructure-as-code files present")

    def request(self, tool: InstalledTool, facts: TargetFacts, job_dir: Path, inputs: ScanInputs) -> JobRequest:
        base = super().request(tool, facts, job_dir, inputs)
        safe_iac = Path(str(resources.files("safe_framework.scanners") / "rules_iac"))
        configs: list[str] = ["--config", str(safe_iac)]
        if inputs.semgrep_iac_rules is not None:
            content = inputs.semgrep_iac_rules / "content"
            for sub in ("dockerfile", "terraform", "yaml/docker-compose", "yaml/kubernetes"):
                if (content / sub).is_dir():
                    configs += ["--config", str(content / sub)]
        args = list(base.args)
        # replace the SAST rule sets with the IaC rule sets only
        cleaned: list[str] = []
        skip = False
        for a in args:
            if skip:
                skip = False
                continue
            if a == "--config":
                skip = True
                continue
            cleaned.append(a)
        cleaned[1:1] = configs
        reads = tuple(p for p in (*base.read_paths, inputs.semgrep_iac_rules, safe_iac) if p is not None)
        return dataclasses.replace(base, args=tuple(cleaned), read_paths=reads)

    def interpret(self, job: Job, res: dict[str, Any], facts: TargetFacts) -> ScanResult:
        base = super().interpret(job, res, facts)
        texts: dict[str, str | None] = {}

        def text(path: str) -> str | None:
            if path not in texts:
                try:
                    texts[path] = read_contained(
                        facts.snapshot, path, max_bytes=2_000_000, require_single_link=False
                    ).decode("utf-8", "replace")
                except (OSError, ValueError):
                    texts[path] = None
            return texts[path]

        findings = []
        for f in base.findings:
            detail = {**dict(f.detail), "category": _iac_category(f.path or "")}
            body = text(f.path) if f.path else None
            key = resource_key(f.path or "", body, f.start_line) if body is not None else None
            if key:
                detail["resource"] = key  # 1.2.0: line-independent identity (fingerprint, remediation verification)
            findings.append(dataclasses.replace(f, tool="semgrep-iac", discipline="iac_config", detail=detail))
        inventory: dict[str, list[str]] = {}
        for rel in sorted(p for p in facts.files if IAC_NAMES.search(p))[:500]:
            body = text(rel)
            keys = resource_inventory(rel, body) if body is not None else []
            if keys:
                inventory[rel] = keys
        coverage = {**dict(base.coverage), "iac_resources": inventory}
        return dataclasses.replace(base, findings=findings, checks=[], coverage=coverage)


def _iac_category(path: str) -> str:
    low = path.lower()
    if "dockerfile" in low:
        return "dockerfile"
    if "compose" in low:
        return "compose"
    if low.endswith(".tf"):
        return "terraform"
    return "kubernetes_or_yaml"


ADAPTERS: tuple[ScannerAdapterM3, ...] = (
    GitleaksAdapter(),
    GitleaksHistoryAdapter(),
    OsvAdapter(),
    OsvOsAdapter(),
    SyftAdapter(),
    SemgrepAdapter(),
    BanditAdapter(),
    ShellcheckAdapter(),
    NativeChecksAdapter(),
    SemgrepIacAdapter(),
)
ADAPTER_BY_ID = {a.adapter_id: a for a in ADAPTERS}

#: Check ids implemented in M3, referenced by SAFE-authored baseline controls (AC-M3-11).
IMPLEMENTED_CHECKS = frozenset(
    {
        "gitleaks.detect",
        "osv.scan",
        "shellcheck.quoting",
        *(
            f"semgrep.{r}"
            for r in (
                "safe.macos.pid-based-client-check",
                "safe.macos.deprecated-privilege-api",
                "safe.macos.userdefaults-secret",
                "safe.macos.trust-all-challenge",
                "safe.macos.shell-subprocess",
                "safe.shell.eval-variable",
                "safe.shell.fixed-tmp-path",
                "safe.shell.unguarded-recursive-delete",
            )
        ),
        "macos.codesign.verify",
        "macos.codesign.stapled_ticket",
        "macos.codesign.hardened_runtime",
        "macos.entitlements.debuggable",
        "macos.entitlements.runtime_exceptions",
        "macos.entitlements.inventory",
        "macos.entitlements.app_sandbox",
        "macos.infoplist.purpose_strings",
        "macos.infoplist.url_handlers",
        "macos.infoplist.ats",
        "macos.infoplist.update_feed",
        "safe.shell.strict_mode",
        "safe.shell.suppressions",
        "safe.launchd.program",
        "safe.launchd.privilege",
        "safe.launchd.output_paths",
        "safe.launchd.environment",
        "safe.launchd.restart",
        "safe.launchd.trigger_paths",
        "safe.launchd.label",
    }
)


def python_tool_for_native() -> str:
    return sys.executable
