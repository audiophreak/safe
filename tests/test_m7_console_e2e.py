# ruff: noqa: E501, F811 - long selectors; pytest fixtures imported from the M6 E2E module
"""M7 console E2E against the real production export served by ``safe serve`` (synthetic data only):

* Reports & release: decision, reasons, downloads (attachment + sandbox CSP), saved export, integrity
  verification, typed decision recording; hostile content inert.
* Risk & remediation: owner identity in validated settings, risk acceptance with typed confirmation, disposition.
* New assessment: per-discipline selection reflected in the plan; multi-target group with roles (UI-11/13).
* Settings: model and reasoning preferences saved without enabling a provider (UI-15).
* Activity indicator: scripted no-progress stall and runner crash → interrupted with Resume (UI-06, AC-M6-05).
* Control matrix: visible controls equal the backend's capability set for every reachable state (AC-M6-06).
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from safe_framework.engine import controller
from safe_framework.engine.controller import Engine
from safe_framework.policy.targets import register_target
from safe_framework.store.db import write_tx
from tests.conftest import BASE_CONFIG, deep_merge, make_repo, write_config
from tests.m7_fixtures import seed
from tests.test_m6_console_e2e import Tab, _reason, browser, svc  # noqa: F401 - fixtures
from tests.test_service import free_port, safe

#: visible page text only: the screen-reader live regions repeat status messages (WCAG 4.1.3)
NOT_LIVE = ":not([aria-live])"
pytestmark = [pytest.mark.slow, pytest.mark.skipif(_reason is not None, reason=f"{_reason}: console E2E NOT validated")]


def _register(engine: Engine, root: Path, name: str) -> None:
    path = make_repo(root / name)
    conn = engine.conn()
    try:
        register_target(conn, engine.layout, str(path), name, attested=True)
    finally:
        conn.close()


def test_reports_governance_and_settings(svc: dict[str, Any], browser: Any, tmp_path: Path) -> None:
    engine = svc["engine"]
    s = seed(engine, tmp_path)
    aid = s["aid"]
    t = Tab(browser, svc["url"])
    try:
        t.go(f"/reports?id={aid}", "Reports & release")
        gate = t.page.get_by_test_id("gate")
        gate.get_by_text("NO-GO").first.wait_for(timeout=15_000)
        assert "established finding(s) of a blocking severity" in gate.inner_text()
        assert t.page.evaluate("window.__x === undefined") and t.dialogs == []
        t.shot("m7-reports-decision")
        # downloads: attachment, sandboxed, no secret
        for fmt in ("html", "md", "csv", "sarif", "json"):
            r = t.page.request.get(f"{svc['url']}/api/v1/assessments/{aid}/report/{fmt}?profile=shareable")
            assert r.status == 200 and r.headers["content-disposition"].startswith("attachment")
            assert r.headers["content-security-policy"].startswith("sandbox")
        t.page.get_by_role("button", name="Save export with manifest").click()
        t.page.get_by_text("Export saved in the assessment's private evidence directory").and_(
            t.page.locator(NOT_LIVE)
        ).wait_for(timeout=15_000)
        t.page.get_by_role("button", name="Verify integrity").click()
        t.page.get_by_text("VERIFIED").and_(t.page.locator(NOT_LIVE)).first.wait_for(timeout=15_000)
        record = t.page.get_by_role("button", name="Record decision")
        assert record.is_disabled()
        t.page.get_by_label(re.compile('Type "RECORD NO-GO"')).fill("RECORD NO-GO")
        record.click()
        t.page.get_by_text("Decision recorded in the audit chain.").and_(t.page.locator(NOT_LIVE)).wait_for(
            timeout=15_000
        )
        # settings: owner identity and model preferences (provider stays disabled)
        t.go("/settings", "Settings")
        t.page.get_by_label("Owner identity (recorded on risk acceptances)").fill("Release Owner")
        t.page.get_by_label("Provider for deep_review").select_option("claude_code")
        t.page.get_by_label("Effort for deep_review").select_option("xhigh")
        t.page.get_by_role("button", name="Save settings").click()
        t.page.get_by_text(re.compile("Saved\\. Routes with a disabled provider")).and_(
            t.page.locator(NOT_LIVE)
        ).wait_for(timeout=15_000)
        t.shot("m7-settings-editable")
        cfg = controller.open_engine().config
        assert cfg.governance.owner_identity == "Release Owner" and cfg.ai.routes["deep_review"].effort == "xhigh"
        assert "claude_code" not in cfg.ai.enabled_providers
        # risk acceptance with typed confirmation, then a disposition
        t.go(f"/governance?id={aid}", "Risk & remediation")
        form = t.page.get_by_test_id("accept-form")
        form.get_by_label(re.compile(re.escape(s["refs"]["runtime_confirmed"]))).check()
        t.page.get_by_label("Justification").fill("WAF rule blocks the payload class until the fix ships")
        t.page.get_by_label(re.compile("Compensating controls")).fill("WAF rule 9001")
        t.page.get_by_label("Residual risk").fill("WAF bypass remains possible")
        t.page.get_by_label(re.compile("^Expires")).fill("2027-02-01T00:00:00Z")
        t.page.get_by_label("Review by (UTC)").fill("2027-01-15T00:00:00Z")
        accept = t.page.get_by_role("button", name="Accept risk")
        assert accept.is_disabled()
        t.page.get_by_label('Type "ACCEPT" to confirm').fill("ACCEPT")
        accept.click()
        t.page.get_by_text("Risk acceptance recorded.").and_(t.page.locator(NOT_LIVE)).wait_for(timeout=15_000)
        t.page.get_by_role("cell", name=re.compile("^active")).first.wait_for(timeout=15_000)
        disp = t.page.get_by_test_id("disposition-form")
        disp.get_by_label("Finding").select_option(s["refs"]["static_scanner"])
        disp.get_by_label("Reason").fill("fixture code that never ships")
        disp.get_by_role("button", name="Record disposition").click()
        t.page.get_by_text("Disposition recorded.").and_(t.page.locator(NOT_LIVE)).wait_for(timeout=15_000)
        t.shot("m7-governance")
        assert t.csp_violations() == [] and t.unexpected_failures() == [], (t.errors, t.failed)
        store = t.page.evaluate("[localStorage.length, sessionStorage.length, document.cookie]")
        assert store == [0, 0, ""]
    finally:
        t.close()


def test_disciplines_and_multi_target_group(svc: dict[str, Any], browser: Any) -> None:
    engine = svc["engine"]
    _register(engine, svc["roots"], "shop-frontend")
    _register(engine, svc["roots"], "shop-backend")
    t = Tab(browser, svc["url"])
    try:
        t.go("/new", "New assessment")
        t.page.get_by_label("Registered target").select_option("shop-frontend")
        t.page.get_by_label("Mode", exact=True).select_option("simulated")
        disciplines = t.page.get_by_test_id("disciplines")
        disciplines.get_by_label("Dependencies (SCA + SBOM)").uncheck()
        disciplines.get_by_label("Configuration").uncheck()
        t.page.get_by_role("cell", name="not_authorized").first.wait_for(timeout=15_000)
        extra = t.page.get_by_test_id("extra-targets")
        extra.get_by_role("button", name="Add target").click()
        extra.get_by_label("Additional target 1", exact=True).select_option("shop-backend")
        extra.get_by_label("Role of additional target 1").select_option("component")
        t.page.get_by_role("checkbox", name=re.compile("I reviewed this plan")).check()
        t.shot("m7-new-multi-target-disciplines")
        t.page.get_by_role("button", name="Start assessment").click()
        t.page.wait_for_url(re.compile(r"/assessment\?id=asm_"), timeout=15_000)
        conn = engine.conn()
        try:
            rows = conn.execute(
                "SELECT s.role, s.capabilities_json, t.name FROM assessment_selections s JOIN assessments a ON a.id=s.assessment_id"
                " JOIN targets t ON t.id=a.target_id ORDER BY s.role DESC"
            ).fetchall()
        finally:
            conn.close()
        assert [(r["name"], r["role"]) for r in rows] == [("shop-frontend", "primary"), ("shop-backend", "component")]
        assert all(json.loads(r["capabilities_json"]) == ["sast", "secrets"] for r in rows)
        assert t.csp_violations() == [] and t.unexpected_failures() == [], (t.errors, t.failed)
    finally:
        t.close()


def _service(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, overrides: dict[str, Any]) -> Iterator[dict[str, Any]]:
    roots = tmp_path / "roots"
    roots.mkdir()
    base = {
        "service": {"reconcile_interval_seconds": 1, "sse_poll_seconds": 0.2},
        "targets": {"api_registration_roots": [str(roots)]},
    }
    write_config(deep_merge(deep_merge(BASE_CONFIG, base), overrides))
    monkeypatch.setenv("SAFE_TOOLS_DIR", str(tmp_path / "no-tools"))
    r = safe("serve", "--detach", "--port", str(free_port()), "--json")
    assert r.returncode == 0, r.stderr + r.stdout
    yield {"url": json.loads(r.stdout)["url"], "roots": roots, "engine": controller.open_engine()}
    safe("shutdown", "--json")
    from safe_framework.service.server import terminate_service

    if controller.open_engine().layout.service_file.exists():
        terminate_service(controller.open_engine().layout)


@pytest.fixture
def stall_svc(engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[dict[str, Any]]:
    """Slow simulated work units and a short stall threshold: a scripted no-progress stall."""
    yield from _service(
        tmp_path,
        monkeypatch,
        {
            "simulation": {"work_unit_seconds": 40.0, "work_units_per_phase": 1},
            "supervision": {"stall_progress_seconds": 2, "heartbeat_interval_seconds": 0.5},
        },
    )


@pytest.fixture
def crash_svc(engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[dict[str, Any]]:
    """The runner kills itself after preparation (fault injection): a scripted crash."""
    yield from _service(tmp_path, monkeypatch, {"simulation": {"crash_runner_after_prepare": True}})


def _wait(engine: Engine, aid: str, states: set[str], timeout: float = 90) -> str:
    deadline = time.monotonic() + timeout
    while True:
        st = controller.get_status(engine, aid, reconcile_first=False)["state"]
        if st in states:
            return str(st)
        assert time.monotonic() < deadline, st
        time.sleep(0.5)


def _start(service: dict[str, Any], name: str) -> str:
    _register(service["engine"], service["roots"], name)
    row, _ = controller.create_assessment(service["engine"], name, "quick", simulate=True)
    controller.start_assessment(service["engine"], str(row["id"]))
    return str(row["id"])


def test_scripted_no_progress_stall_indicator(stall_svc: dict[str, Any], browser: Any) -> None:
    aid = _start(stall_svc, "slow-app")
    t = Tab(browser, stall_svc["url"])
    try:
        t.go(f"/assessment?id={aid}")
        t.page.get_by_text("active no recent progress").and_(t.page.locator(NOT_LIVE)).first.wait_for(timeout=60_000)
        assert not re.search(r"\d+\s?%", t.page.locator("main").inner_text())  # never a percentage
        t.shot("m7-indicator-no-recent-progress")
        t.page.get_by_role("button", name="Stop", exact=True).click()
        _wait(stall_svc["engine"], aid, {"STOPPED", "COMPLETED_WITH_LIMITATIONS"})
        t.page.get_by_text(re.compile("^stopped$|stopped; resumable")).and_(t.page.locator(NOT_LIVE)).first.wait_for(
            timeout=30_000
        )
        assert t.csp_violations() == [], t.errors
    finally:
        t.close()


def test_scripted_runner_crash_shows_interrupted_and_resume(crash_svc: dict[str, Any], browser: Any) -> None:
    aid = _start(crash_svc, "crashy-app")
    _wait(crash_svc["engine"], aid, {"INTERRUPTED"})
    t = Tab(browser, crash_svc["url"])
    try:
        t.go(f"/assessment?id={aid}")
        t.page.get_by_text("interrupted; resumable from checkpoint").and_(t.page.locator(NOT_LIVE)).first.wait_for(
            timeout=30_000
        )
        t.page.get_by_role("button", name="Resume", exact=True).wait_for(timeout=15_000)
        assert t.page.get_by_role("button", name="Stop", exact=True).count() == 0
        t.shot("m7-indicator-interrupted")
        assert t.csp_violations() == [], t.errors
    finally:
        t.close()


def test_controls_match_backend_capabilities_for_every_state(svc: dict[str, Any], browser: Any, tmp_path: Path) -> None:
    """AC-M6-06: for each seeded state, the monitor shows exactly the controls the backend reports."""
    engine = svc["engine"]
    _register(engine, svc["roots"], "matrix-app")
    states = [
        "CREATED",
        "STOPPED",
        "INTERRUPTED",
        "FAILED",
        "COMPLETED",
        "COMPLETED_WITH_LIMITATIONS",
        "WAITING_FOR_DEPENDENCY",
        "STOP_REQUESTED",
    ]
    ids = {}
    for st in states:
        row, _ = controller.create_assessment(
            engine, "matrix-app", "quick", simulate=True, idempotency_key=f"matrix-{st}"
        )
        conn = engine.conn()
        try:
            with write_tx(conn):
                conn.execute("UPDATE assessments SET state=? WHERE id=?", (st, row["id"]))
        finally:
            conn.close()
        ids[st] = str(row["id"])
    t = Tab(browser, svc["url"])
    controls = {"stop": "Stop", "resume": "Resume", "force_stop": "Force stop", "retry_failed": "Retry failed units"}
    checked = 0
    try:
        for st, aid in ids.items():
            t.go(f"/assessment?id={aid}")
            t.page.get_by_role("heading", level=1).first.wait_for(timeout=15_000)
            t.page.wait_for_timeout(500)
            caps = t.page.request.get(f"{svc['url']}/api/v1/assessments/{aid}/overview").json()["capabilities"]
            for cap, label in controls.items():
                visible = t.page.get_by_role("button", name=label, exact=True).count() > 0
                assert visible == bool(caps[cap]), (st, cap, caps)
                checked += 1
        t.shot("m7-control-matrix-last-state")
        assert checked == len(states) * len(controls)
    finally:
        t.close()
