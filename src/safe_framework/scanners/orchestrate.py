"""Running one adapter end to end: availability → containment → sandboxed job → interpretation."""

from __future__ import annotations

import contextlib
import os
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from safe_framework.fsutil import remove_owned_tree
from safe_framework.paths import Layout
from safe_framework.scanners.adapters import (
    Outcome,
    ScanInputs,
    ScannerAdapterM3,
    ScanResult,
    TargetFacts,
    common_failure,
)
from safe_framework.scanners.execution import Job, prepare
from safe_framework.scanners.sandbox import sandbox_available
from safe_framework.scanners.toolchain import (
    InstalledTool,
    ToolSpec,
    data_snapshot,
    discover,
    load_manifest,
)

#: (records, timed_out, cancelled) for a prepared job.
JobRunner = Callable[[Job], tuple[list[dict[str, Any]], bool, bool]]


@dataclass
class AdapterRun:
    adapter_id: str
    tool_id: str | None
    tool_version: str | None
    tool_sha256: str | None
    result: ScanResult
    job: Job | None = None
    inputs: dict[str, Any] = field(default_factory=dict)

    @property
    def outcome(self) -> Outcome:
        return self.result.outcome


def native_tool() -> InstalledTool:
    """The pinned interpreter running SAFE's standard-library-only native check script."""
    spec = ToolSpec(
        id="safe-native",
        title="SAFE native checks",
        version="1",
        licence="Apache-2.0",
        kind="python",
        module="native_checks",
        publisher_integrity="part of SAFE",
        network="none",
    )
    root = Path(os.path.dirname(os.path.realpath(__file__)))
    return _NativeTool(spec, root, {"executable": os.path.realpath(sys.executable)})


class _NativeTool(InstalledTool):
    @property
    def executable(self) -> Path:
        return Path(str(self.receipt["executable"]))

    def argv(self) -> list[str]:
        return [str(self.executable), "-I", "-B"]


def scan_inputs(layout: Layout) -> tuple[ScanInputs, dict[str, Any]]:
    m = load_manifest()
    record: dict[str, Any] = {}
    rules = data_snapshot(layout, m.data_item("semgrep-rules"))
    osv = data_snapshot(layout, m.data_item("osv-db"))
    osv_os = data_snapshot(layout, m.data_item("osv-db-os"))
    iac = data_snapshot(layout, m.data_item("semgrep-rules-iac"))
    if osv_os:
        record["osv-db-os"] = {
            "version": osv_os[1].get("version"),
            "sha256": osv_os[1].get("content_sha256"),
            "acquired_at": osv_os[1].get("acquired_at"),
        }
    if iac:
        record["semgrep-rules-iac"] = {"version": iac[1].get("version"), "sha256": iac[1].get("download_sha256")}
    if rules:
        record["semgrep-rules"] = {"version": rules[1].get("version"), "sha256": rules[1].get("download_sha256")}
    if osv:
        record["osv-db"] = {
            "version": osv[1].get("version"),
            "sha256": osv[1].get("content_sha256"),
            "acquired_at": osv[1].get("acquired_at"),
        }
    return ScanInputs(
        semgrep_rules=rules[0] if rules else None,
        osv_db=osv[0] if osv else None,
        data_versions={k: str(v.get("version")) for k, v in record.items()},
        osv_db_os=osv_os[0] if osv_os else None,
        osv_db_os_acquired=str(osv_os[1].get("acquired_at")) if osv_os else None,
        osv_db_acquired=str(osv[1].get("acquired_at")) if osv and osv[1].get("acquired_at") else None,
        semgrep_iac_rules=iac[0] if iac else None,
    ), record


def run_adapter(
    adapter: ScannerAdapterM3,
    layout: Layout,
    facts: TargetFacts,
    job_dir: Path,
    runner: JobRunner,
    *,
    consent: frozenset[str] = frozenset(),
) -> AdapterRun:
    inputs, record = scan_inputs(layout)
    no_sandbox = sandbox_available()
    if no_sandbox is not None:
        return AdapterRun(
            adapter.adapter_id, adapter.tool_id, None, None, ScanResult(Outcome.CONTAINMENT_UNAVAILABLE, no_sandbox)
        )
    support = adapter.supports(facts)
    if not support.supported:
        return AdapterRun(
            adapter.adapter_id, adapter.tool_id, None, None, ScanResult(Outcome.UNSUPPORTED, support.reason)
        )
    if adapter.network_disclosure and adapter.adapter_id not in consent:
        return AdapterRun(
            adapter.adapter_id,
            adapter.tool_id,
            None,
            None,
            ScanResult(
                Outcome.NOT_AUTHORIZED, "tool discloses target data to a network service; per-target consent not given"
            ),
        )
    if adapter.tool_id is None:
        tool = native_tool()
        version, sha = "1", None
    else:
        status, installed = discover(layout, load_manifest().tool(adapter.tool_id))
        if installed is None:
            return AdapterRun(
                adapter.adapter_id,
                adapter.tool_id,
                status.version,
                None,
                ScanResult(Outcome.UNAVAILABLE, status.reason),
            )
        tool, version, sha = installed, status.version, status.executable_sha256
    if adapter.adapter_id == "semgrep" and inputs.semgrep_rules is None:
        record["semgrep-rules"] = "not installed (SAFE rules only)"
    if adapter.adapter_id == "osv-os" and inputs.osv_db_os is None:
        return AdapterRun(
            adapter.adapter_id,
            adapter.tool_id,
            version,
            sha,
            ScanResult(Outcome.UNAVAILABLE, "no offline OSV distribution database installed (osv-db-os)"),
        )
    if adapter.adapter_id == "semgrep-iac" and inputs.semgrep_iac_rules is None:
        return AdapterRun(
            adapter.adapter_id,
            adapter.tool_id,
            version,
            sha,
            ScanResult(Outcome.UNAVAILABLE, "IaC rule set not installed (semgrep-rules-iac)"),
        )
    if adapter.adapter_id == "osv-scanner" and inputs.osv_db is None:
        return AdapterRun(
            adapter.adapter_id,
            adapter.tool_id,
            version,
            sha,
            ScanResult(Outcome.UNAVAILABLE, "no offline vulnerability database installed"),
        )
    adapter.prepare_scratch(job_dir, facts, inputs)
    job = prepare(adapter.request(tool, facts, job_dir, inputs))
    try:
        records, timed_out, cancelled = runner(job)
        res = next((r for r in records if r.get("type") == "result"), None)
        failure = common_failure(res, timed_out=timed_out, cancelled=cancelled)
        result = failure or adapter.interpret(job, res or {}, facts)
        if failure is not None:
            result.raw_files = {n: job.out_dir / n for n in ("stdout", "stderr") if (job.out_dir / n).is_file()}
    finally:
        with contextlib.suppress(OSError):
            remove_owned_tree(job.scratch, allowed_parent=job.job_dir)
    return AdapterRun(
        adapter.adapter_id,
        adapter.tool_id,
        version,
        sha,
        result,
        job,
        {"data": record, "sandbox_profile_sha256": job.profile_sha256},
    )
