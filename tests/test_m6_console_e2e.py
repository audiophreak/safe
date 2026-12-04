"""SAFE Console end to end (AC-M6): the real production export served by a real ``safe serve`` process, driven by
Playwright in SAFE's host headless Chromium. That browser is used only for SAFE's own loopback console and is
independent of the isolated target browser adapter. Synthetic targets and data only.

Skipped (= NOT validated) when Playwright, the SAFE-managed host browser or the built export are missing.
UI evidence (screenshots) is written only when ``SAFE_M6_UI_EVIDENCE`` names a directory outside the repository.
"""

from __future__ import annotations

import json
import os
import re
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from safe_framework.dynamic import session as D
from safe_framework.engine import controller
from safe_framework.engine.controller import Engine
from safe_framework.service.app import CONSOLE_DIR
from safe_framework.store import repo
from safe_framework.store.db import write_tx
from tests.conftest import BASE_CONFIG, deep_merge, make_repo, write_config
from tests.m5_fixtures import SyntheticServer
from tests.test_service import free_port, safe

#: visible page text only: the screen-reader live regions repeat status messages (WCAG 4.1.3)
NOT_LIVE = ":not([aria-live])"
pytestmark = pytest.mark.slow

BROWSERS = Path(
    os.environ.get(
        "SAFE_TEST_PLAYWRIGHT_BROWSERS", str(Path.home() / "Library/Application Support/SAFE/tools/playwright-browsers")
    )
)
EVIDENCE_DIR = os.environ.get("SAFE_M6_UI_EVIDENCE")
HOSTILE = '<img src=x onerror="window.__safe_xss=1"><script>window.__safe_xss=2</script>'
NAV = ["/", "/new", "/assessment-list", "/approvals", "/findings", "/targets", "/audit", "/settings"]


def _why() -> str | None:
    try:
        import playwright.sync_api  # noqa: F401
    except ImportError:
        return "Playwright not installed"
    if not any(BROWSERS.glob("chromium_headless_shell-*")):
        return f"SAFE-managed host browser not installed at {BROWSERS}"
    if not (CONSOLE_DIR / "index.html").is_file():
        return "console export not built (tools/build_console.py)"
    return None


_reason = _why()
pytestmark = [pytest.mark.slow, pytest.mark.skipif(_reason is not None, reason=f"{_reason}: console E2E NOT validated")]


@pytest.fixture
def svc(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest
) -> Iterator[dict[str, Any]]:
    roots = tmp_path / "roots"
    roots.mkdir()
    write_config(
        deep_merge(
            BASE_CONFIG,
            {
                "simulation": {"work_unit_seconds": 1.0},
                "service": {"reconcile_interval_seconds": 1, "sse_poll_seconds": 0.2},
                "targets": {"api_registration_roots": [str(roots)]},
            },
        )
    )
    empty = tmp_path / "no-tools"
    empty.mkdir()
    real = Path(os.environ.get("SAFE_TEST_TOOLS_DIR", str(Path.home() / "Library/Application Support/SAFE/tools")))
    use_real = request.node.get_closest_marker("real_scanners") is not None and (real / "semgrep").is_dir()
    # the service (and the runners it spawns) read installed scanners from here; read-only use
    monkeypatch.setenv("SAFE_TOOLS_DIR", str(real if use_real else empty))
    port = free_port()
    r = safe("serve", "--detach", "--port", str(port), "--json")
    assert r.returncode == 0, r.stderr + r.stdout
    yield {
        "url": json.loads(r.stdout)["url"],
        "roots": roots,
        "engine": controller.open_engine(),
        "real_scanners": use_real,
    }
    safe("shutdown", "--json")
    from safe_framework.service.server import terminate_service

    if controller.open_engine().layout.service_file.exists():
        terminate_service(controller.open_engine().layout)
    _teardown_environments(controller.open_engine())


def _teardown_environments(engine: Engine) -> None:
    """A failed test must not leave runtime environments behind (found in M8: a test that failed mid-session left
    its replica running). Every uncleaned environment of this test's own installation is torn down through SAFE's
    verified teardown, then this installation's labelled orphans are swept."""
    from safe_framework.runtime.docker import Docker
    from safe_framework.runtime.environment import EnvironmentManager

    conn = engine.conn()
    try:
        envs = [r[0] for r in conn.execute("SELECT id FROM runtime_environments WHERE state != 'cleaned'")]
    finally:
        conn.close()
    if not envs:
        return
    mgr = EnvironmentManager(engine, Docker(engine.config.runtime.docker_executable))
    for env_id in envs:
        mgr.teardown(env_id, reason="test teardown")
    mgr.recover()


@pytest.fixture
def browser(monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    from playwright.sync_api import sync_playwright

    monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", str(BROWSERS))
    with sync_playwright() as p:
        b = p.chromium.launch(headless=True, args=["--disable-background-networking", "--no-first-run"])
        yield b
        b.close()


class Tab:
    """One signed-in browser context (own cookie jar) with console/CSP error capture."""

    def __init__(self, browser: Any, url: str, *, viewport: tuple[int, int] = (1280, 860), sign_in: bool = True):
        self.base = url
        self.ctx = browser.new_context(viewport={"width": viewport[0], "height": viewport[1]})
        self.page = self.ctx.new_page()
        self.errors: list[str] = []
        self.dialogs: list[str] = []
        self.page.on("console", lambda m: self.errors.append(m.text) if m.type == "error" else None)
        self.page.on("pageerror", lambda e: self.errors.append(str(e)))
        self.failed: list[str] = []
        self.page.on(
            "response",
            lambda r: self.failed.append(f"{r.status} {r.request.method} {r.url}") if r.status >= 400 else None,
        )
        self.page.on("dialog", lambda d: (self.dialogs.append(d.message), d.dismiss()))
        if sign_in:
            r = safe("open", "--print-url", "--json")
            assert r.returncode == 0, r.stderr
            self.launch_url = json.loads(r.stdout)["url"]
            self.page.goto(self.launch_url)
            self.page.wait_for_url(url + "/", timeout=15_000)
            self.page.get_by_role("heading", name="Dashboard").wait_for(timeout=15_000)

    def go(self, path: str, heading: str | None = None) -> Any:
        self.page.goto(self.base + path)
        if heading:
            self.page.get_by_role("heading", name=heading, exact=False).first.wait_for(timeout=15_000)
        return self.page

    def shot(self, name: str) -> None:
        if EVIDENCE_DIR:
            d = Path(EVIDENCE_DIR)
            d.mkdir(parents=True, exist_ok=True)
            self.page.screenshot(path=str(d / f"{name}.png"), full_page=True)

    def csp_violations(self) -> list[str]:
        return [e for e in self.errors if "Content Security Policy" in e or "Refused to" in e]

    def unexpected_failures(self) -> list[str]:
        """HTTP errors other than the deliberate ones a test provokes (401/403/409 on API calls)."""
        return [f for f in self.failed if not re.match(r"^(401|403|409) ", f)]

    def close(self) -> None:
        self.ctx.close()


def _target(svc: dict[str, Any], name: str, files: dict[str, str] | None = None) -> Path:
    return make_repo(svc["roots"] / name, files)


# ------------------------------------------------------------------------------------------- navigation


def test_navigation_responsive_dark_mode_csp_and_no_browser_storage(svc: dict[str, Any], browser: Any) -> None:
    for vw, label in (((1280, 860), "desktop"), ((390, 844), "mobile")):
        t = Tab(browser, svc["url"], viewport=vw)
        try:
            for path in NAV:
                t.go(path)
                t.page.get_by_role("heading", level=1).first.wait_for(timeout=15_000)
                nav = t.page.get_by_role("navigation", name="Main")
                assert nav.is_visible()
                t.shot(f"{label}{path.replace('/', '-') or '-dashboard'}")
            # client-side navigation through the menu works without full reloads
            t.go("/")
            t.page.get_by_role("link", name="Approvals").first.click()
            t.page.get_by_role("heading", name="Approval queue").wait_for(timeout=15_000)
            # dark mode toggle (not persisted)
            dark0 = t.page.evaluate("document.documentElement.classList.contains('dark')")
            t.page.get_by_role("button", name=re.compile("Switch to (dark|light) mode")).click()
            assert t.page.evaluate("document.documentElement.classList.contains('dark')") != dark0
            t.shot(f"{label}-approvals-toggled-theme")
            # nothing in browser storage; the session cookie is HttpOnly (invisible to scripts)
            store = t.page.evaluate("[localStorage.length, sessionStorage.length, document.cookie]")
            assert store == [0, 0, ""], store
            assert t.csp_violations() == [], t.csp_violations()
            assert t.unexpected_failures() == [], t.unexpected_failures()
        finally:
            t.close()


def test_unauthenticated_browser_and_launch_token_replay(svc: dict[str, Any], browser: Any) -> None:
    signed = Tab(browser, svc["url"])
    anon = Tab(browser, svc["url"], sign_in=False)
    try:
        anon.go("/")
        anon.page.get_by_role("heading", name="Sign-in required").wait_for(timeout=15_000)
        for api in ("/api/v1/dashboard", "/api/v1/approvals", "/api/v1/settings", "/api/v1/audit"):
            status = anon.page.evaluate(f"fetch('{api}').then(r => r.status)")
            assert status == 401, api
        # a cross-origin style mutation without CSRF is refused even with a valid session cookie
        status = signed.page.evaluate(
            "fetch('/api/v1/service/shutdown', {method: 'POST', headers: {'Content-Type': 'application/json'},"
            " body: '{}'}).then(r => r.status)"
        )
        assert status == 403
        # the one-time launch URL cannot be replayed in another browser
        anon.page.goto(signed.launch_url)
        anon.page.get_by_text("Sign-in failed").and_(anon.page.locator(NOT_LIVE)).wait_for(timeout=15_000)
        anon.go("/")
        anon.page.get_by_role("heading", name="Sign-in required").wait_for(timeout=15_000)
        anon.shot("unauthenticated")
    finally:
        signed.close()
        anon.close()


# ------------------------------------------------------------------------------------------- assessments


def test_register_target_review_plan_start_monitor_refresh_stop_resume(svc: dict[str, Any], browser: Any) -> None:
    path = _target(svc, "e2e-sim")
    t = Tab(browser, svc["url"])
    try:
        t.go("/new", "New assessment")
        t.page.get_by_role("button", name="Register a target…").click()
        t.page.get_by_label("Repository path").fill(str(path))
        t.page.get_by_label("Name").fill("e2e-sim")
        t.page.get_by_role("checkbox", name=re.compile("I own this application")).check()
        t.page.get_by_role("button", name="Register", exact=True).click()
        t.page.get_by_text("Target registered.").and_(t.page.locator(NOT_LIVE)).wait_for(timeout=15_000)
        t.page.get_by_label("Registered target").select_option("e2e-sim")
        t.page.get_by_label("Mode", exact=True).select_option("simulated")
        t.page.get_by_role("heading", name="7 · Actual plan").wait_for()
        t.page.get_by_text("Target e2e-sim").and_(t.page.locator(NOT_LIVE)).wait_for(timeout=15_000)
        start = t.page.get_by_role("button", name="Start assessment")
        assert start.is_disabled()  # the plan must be reviewed first
        t.page.get_by_role("checkbox", name=re.compile("I reviewed this plan")).check()
        t.shot("new-assessment-plan")
        start.click()
        t.page.wait_for_url(re.compile(r"/assessment\?id=asm_"), timeout=15_000)
        aid = t.page.url.split("id=", 1)[1]
        t.page.get_by_text("SIMULATED").and_(t.page.locator(NOT_LIVE)).first.wait_for()
        t.page.get_by_text("connected").and_(t.page.locator(NOT_LIVE)).first.wait_for(timeout=20_000)
        t.page.locator("li", has_text="work_unit").first.wait_for(timeout=30_000)
        t.shot("monitor-running")
        # refresh does not interrupt the assessment; durable replay restores the event list
        t.page.reload()
        t.page.locator("li", has_text="work_unit").first.wait_for(timeout=30_000)
        st = controller.get_status(svc["engine"], aid, reconcile_first=False)
        assert st["state"] in ("RUNNING", "PREPARING", "QUEUED")
        # no fabricated percentage anywhere: only counted work units
        assert not re.search(r"\d+\s?%", t.page.locator("main").inner_text())
        t.page.get_by_role("button", name="Stop", exact=True).click()
        _wait_state(svc["engine"], aid, {"STOPPED"})
        t.page.get_by_role("button", name="Resume", exact=True).wait_for(timeout=20_000)
        t.page.get_by_role("button", name="Resume", exact=True).click()
        _wait_state(svc["engine"], aid, {"RUNNING", "PREPARING", "QUEUED", "COMPLETED_WITH_LIMITATIONS"})
        # force stop needs the typed confirmation
        force = t.page.get_by_role("button", name="Force stop")
        if force.count():
            assert force.is_disabled()
            t.page.get_by_label("Force stop confirmation").fill("FORCE STOP")
            assert force.is_enabled()
        t.page.get_by_role("button", name="Stop", exact=True).click()
        _wait_state(svc["engine"], aid, {"STOPPED", "COMPLETED_WITH_LIMITATIONS"})
        t.shot("monitor-stopped")
        assert t.csp_violations() == [] and t.unexpected_failures() == [], (t.errors, t.failed)
    finally:
        t.close()


def _wait_state(engine: Engine, aid: str, states: set[str], timeout: float = 60) -> str:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        st = controller.get_status(engine, aid, reconcile_first=False)["state"]
        if st in states:
            return str(st)
        time.sleep(0.3)
    raise AssertionError(f"{aid} did not reach {states} (last {st})")


def test_hostile_content_renders_as_inert_text(svc: dict[str, Any], browser: Any) -> None:
    from safe_framework.policy.targets import register_target

    eng = svc["engine"]
    path = _target(svc, "hostile", {"README.md": HOSTILE + "\n", "app.py": "x = 1\n"})
    conn = eng.conn()
    try:
        register_target(conn, eng.layout, str(path), "hostile", attested=True)
    finally:
        conn.close()
    row, _ = controller.create_assessment(eng, "hostile", "quick", simulate=True)
    aid = str(row["id"])
    conn = eng.conn()
    try:
        with write_tx(conn):
            repo.append_event(conn, aid, "warning", {"message": HOSTILE, "path": "../../" + HOSTILE})
    finally:
        conn.close()
    t = Tab(browser, svc["url"])
    try:
        for p in (f"/assessment?id={aid}", "/audit?x=1", f"/findings?assessment={aid}"):
            t.go(p)
            t.page.wait_for_timeout(1500)
        t.go("/audit")
        t.page.get_by_text("window.__safe_xss", exact=False).and_(t.page.locator(NOT_LIVE)).first.wait_for(
            timeout=15_000
        )
        t.shot("hostile-content-as-text")
        assert t.page.evaluate("typeof window.__safe_xss") == "undefined"
        assert t.dialogs == []
        assert t.page.locator("main img[src='x']").count() == 0
    finally:
        t.close()


# ------------------------------------------------------------------------------------------- approvals


def _staging_waiting(svc: dict[str, Any], srv: SyntheticServer, name: str, ceiling: str, policy: str) -> dict[str, Any]:
    from safe_framework.schemas.common import PolicyLevel
    from tests.m4_fixtures import make_target, static_assessment
    from tests.m5_fixtures import manifest, runtime_spec, target_files

    eng = svc["engine"]
    tmp = svc["roots"] / f"{name}-work"
    tmp.mkdir()
    mp = pytest.MonkeyPatch()
    try:
        t = make_target(eng, tmp, name, files=target_files("vulnerable", tmp))
        aid = static_assessment(eng, t, mp, tmp)
    finally:
        mp.undo()
    m = manifest(ceiling=ceiling, env_class="staging", destination_port=srv.port)
    spec = runtime_spec(endpoints=("/", "/search?q=x", "/redirect?next=/", "/admin", "/fetch?url=", "/health"))
    st = D.start_session(eng, aid, spec=spec, manifest=m, policy=PolicyLevel(policy))
    st = D.run_session(eng, st["session_id"])
    assert st["state"] == "WAITING_FOR_APPROVAL", st["state_reason"]
    return st


def test_approvals_p4_typed_confirmation_concurrent_tabs_revoke_report_only(svc: dict[str, Any], browser: Any) -> None:
    srv = SyntheticServer()
    a_tab = b_tab = None
    try:
        first = _staging_waiting(svc, srv, "stg4", "P4", "P4")
        second = _staging_waiting(svc, srv, "stg4b", "P4", "P4")
        (req4,) = first["approvals"]
        (req_b,) = second["approvals"]
        a_tab = Tab(browser, svc["url"])
        b_tab = Tab(browser, svc["url"])
        for tab in (a_tab, b_tab):
            tab.go("/approvals", "Approval queue")
            tab.page.get_by_text(req4["approval_id"]).and_(tab.page.locator(NOT_LIVE)).wait_for(timeout=15_000)
        a = a_tab.page
        card4 = a.locator("section", has_text=req4["approval_id"])
        card4.get_by_text("P4 owner approval").wait_for()
        for field in ("Exact action", "Target, scope and limits", "Evidence and finding", "Effects and risks"):
            card4.get_by_text(field).wait_for()
        a_tab.shot("approvals-p4")
        approve = card4.get_by_role("button", name="Approve exactly this action")
        assert approve.is_disabled()
        card4.get_by_label(re.compile("Type the confirmation code")).fill("wrong-code")
        assert approve.is_disabled()
        card4.get_by_label(re.compile("Type the confirmation code")).fill(req4["confirm_with"])
        approve.click()
        a.get_by_text("Recorded: APPROVED").and_(a.locator(NOT_LIVE)).wait_for(timeout=15_000)
        # the second tab still shows the stale pending card: the backend rejects its decision
        b_card = b_tab.page.locator("section", has_text=req4["approval_id"])
        b_card.get_by_role("button", name="Deny").click()
        b_tab.page.get_by_text(re.compile("only pending requests can be decided|approval is APPROVED")).and_(
            b_tab.page.locator(NOT_LIVE)
        ).wait_for(timeout=15_000)
        b_tab.shot("approvals-concurrent-conflict")
        # revoke from tab A
        a.get_by_label("State").select_option("APPROVED")
        card = a.locator("section", has_text=req4["approval_id"])
        card.get_by_role("button", name="Revoke approval").click()
        a.get_by_text(re.compile("Recorded: REVOKED")).and_(a.locator(NOT_LIVE)).wait_for(timeout=15_000)
        # report only on the other request
        a.get_by_label("State").select_option("PENDING")
        cb = a.locator("section", has_text=req_b["approval_id"])
        cb.get_by_role("button", name="Report only").click()
        a.get_by_text(re.compile("Recorded: DECLINED_REPORT_ONLY")).and_(a.locator(NOT_LIVE)).wait_for(timeout=15_000)
        states = {r["approval_id"]: r["state"] for r in _approvals(svc["engine"])}
        assert states[req4["approval_id"]] == "REVOKED" and states[req_b["approval_id"]] == "DECLINED_REPORT_ONLY"
        decisions = [d for r in _approvals(svc["engine"]) for d in r["decisions"]]
        assert any(d["channel"] == "console_session" and d["typed_confirmation"] for d in decisions)
        assert a_tab.csp_violations() == [] and b_tab.csp_violations() == []
    finally:
        for tab in (a_tab, b_tab):
            if tab is not None:
                tab.close()
        srv.close()


def test_production_session_shows_restriction_banner_and_refuses_p3(svc: dict[str, Any], browser: Any) -> None:
    """AC-M6-10 on a loopback production-class fixture (never a real production system)."""
    from safe_framework.schemas.common import PolicyLevel
    from tests.m4_fixtures import make_target, static_assessment
    from tests.m5_fixtures import manifest, runtime_spec, target_files

    eng = svc["engine"]
    srv = SyntheticServer()
    t = None
    try:
        tmp = svc["roots"] / "prod-work"
        tmp.mkdir()
        mp = pytest.MonkeyPatch()
        try:
            aid = static_assessment(
                eng, make_target(eng, tmp, "prodapp", files=target_files("vulnerable", tmp)), mp, tmp
            )
        finally:
            mp.undo()
        m = manifest(
            env_class="production",
            ceiling="P2",
            destination_port=srv.port,
            production=True,
            allowed_checks=("http.observe", "check.security_headers"),
        )
        spec = runtime_spec(endpoints=("/", "/admin"))
        t = Tab(browser, svc["url"])
        # through the console API (session + CSRF): P3 for production is refused
        t.go(f"/assessment?id={aid}")
        t.page.get_by_label("Runtime specification").fill(spec.model_dump_json())
        t.page.get_by_label("Authorization manifest v2").fill(m.model_dump_json())
        t.page.get_by_label("Policy", exact=True).select_option("P3")
        t.page.get_by_role("button", name="Provision and verify").click()
        t.page.get_by_text(re.compile("limited to P1/P2")).and_(t.page.locator(NOT_LIVE)).wait_for(timeout=30_000)
        t.page.get_by_label("Policy", exact=True).select_option("P2")
        t.page.get_by_role("button", name="Provision and verify").click()
        t.page.get_by_text(re.compile(r"Session dyn_[0-9a-f]+: READY")).and_(t.page.locator(NOT_LIVE)).wait_for(
            timeout=30_000
        )
        t.page.get_by_role("link", name="Open session").click()
        t.page.get_by_text("PRODUCTION target: only P1/P2").and_(t.page.locator(NOT_LIVE)).wait_for(timeout=15_000)
        t.shot("production-restriction-banner")
        sid = t.page.url.split("id=", 1)[1]
        D.stop_session(eng, sid)
        assert PolicyLevel.P2.rank == 2
    finally:
        if t is not None:
            t.close()
        srv.close()


def _approvals(engine: Engine) -> list[dict[str, Any]]:
    from safe_framework.dynamic import approvals as ap

    conn = engine.conn()
    try:
        return ap.list_requests(conn)
    finally:
        conn.close()


# ------------------------------------------------------------------------------------------- Docker-backed flows


def _docker_reason() -> str | None:
    from tests.test_m5_dynamic import _why as docker_why
    from tests.test_m6_runtime import _tw

    return docker_why or _tw


_dw = _docker_reason()
needs_runtime = pytest.mark.skipif(_dw is not None, reason=f"{_dw}: console runtime E2E NOT validated")
REAL_TOOLS = Path(os.environ.get("SAFE_TEST_TOOLS_DIR", str(Path.home() / "Library/Application Support/SAFE/tools")))
VULN_PY = (
    "import subprocess\n\n\ndef run(cmd):\n    return subprocess.call(cmd, shell=True)\n\n\n"
    "def calc(expr):\n    return eval(expr)\n"
)


@needs_runtime
def test_p5_request_is_labelled_distinctly(svc: dict[str, Any], browser: Any) -> None:
    from safe_framework.schemas.common import PolicyLevel
    from tests.m4_fixtures import make_target, static_assessment
    from tests.m5_fixtures import manifest, runtime_spec, target_files

    eng = svc["engine"]
    tmp = svc["roots"] / "p5-work"
    tmp.mkdir()
    mp = pytest.MonkeyPatch()
    try:
        aid = static_assessment(eng, make_target(eng, tmp, "p5app", files=target_files("vulnerable", tmp)), mp, tmp)
    finally:
        mp.undo()
    st = D.start_session(eng, aid, spec=runtime_spec(), manifest=manifest(ceiling="P5"), policy=PolicyLevel.P5)
    t = None
    try:
        st = D.run_session(eng, st["session_id"])
        assert st["state"] == "WAITING_FOR_APPROVAL", st["state_reason"]
        req = st["approvals"][0]
        t = Tab(browser, svc["url"])
        t.go("/approvals", "Approval queue")
        card = t.page.locator("section", has_text=req["approval_id"])
        card.get_by_text("P5 autonomous-rule action").wait_for(timeout=15_000)
        t.shot("approvals-p5")
        card.get_by_role("button", name="Deny").click()
        t.page.get_by_text(re.compile("Recorded: DENIED")).and_(t.page.locator(NOT_LIVE)).wait_for(timeout=15_000)
    finally:
        if t is not None:
            t.close()
        D.stop_session(eng, st["session_id"])


@needs_runtime
@pytest.mark.real_scanners
def test_real_scan_then_isolated_https_runtime_session_through_the_console(svc: dict[str, Any], browser: Any) -> None:
    """Static scan with the installed scanners, then an HTTPS isolated replica with the browser adapter, all from
    the console; ends with every environment resource verified absent."""
    from safe_framework.policy.targets import register_target
    from safe_framework.runtime.spec import RuntimeToolSpec
    from tests.m5_fixtures import manifest, runtime_spec_tls, target_files
    from tests.test_m6_runtime import use_tool_images

    eng = svc["engine"]
    scanners_ok = bool(svc["real_scanners"])
    files = {**target_files("vulnerable", svc["roots"] / "src"), "service.py": VULN_PY}
    path = make_repo(svc["roots"] / "e2e-runtime", files)
    conn = eng.conn()
    try:
        register_target(conn, eng.layout, str(path), "e2e-runtime", attested=True)
    finally:
        conn.close()
    t = Tab(browser, svc["url"])
    try:
        t.go("/new", "New assessment")
        t.page.get_by_label("Registered target").select_option("e2e-runtime")
        t.page.get_by_label("Mode", exact=True).select_option("static")
        t.page.get_by_text("Target e2e-runtime").and_(t.page.locator(NOT_LIVE)).wait_for(timeout=15_000)
        t.page.get_by_role("checkbox", name=re.compile("I reviewed this plan")).check()
        t.page.get_by_role("button", name="Start assessment").click()
        t.page.wait_for_url(re.compile(r"/assessment\?id=asm_"), timeout=15_000)
        aid = t.page.url.split("id=", 1)[1]
        _wait_state(eng, aid, {"COMPLETED", "COMPLETED_WITH_LIMITATIONS"}, timeout=300)
        st = controller.get_status(eng, aid)
        assert st["simulated"] is False
        if scanners_ok:
            conn = eng.conn()
            try:
                ran = {
                    r[0]
                    for r in conn.execute(
                        "SELECT adapter_id FROM scanner_runs WHERE assessment_id=? AND outcome LIKE 'succeeded%'",
                        (aid,),
                    )
                }
            finally:
                conn.close()
            assert {"semgrep", "bandit"} <= ran, ran
        t.go(f"/findings?assessment={aid}")
        t.page.get_by_text(re.compile(r"\d+ of \d+ findings")).and_(t.page.locator(NOT_LIVE)).wait_for(timeout=15_000)
        if scanners_ok:
            t.page.locator("td", has_text="static").first.wait_for(timeout=15_000)
            t.page.locator("td button", has_text="evd_").first.click()
            t.page.get_by_text("SHA-256").and_(t.page.locator(NOT_LIVE)).first.wait_for(timeout=15_000)
            t.shot("findings-real-scan-evidence")
        # runtime: paste the owner's runtime specification and manifest (JSON is valid YAML)
        use_tool_images(eng)
        spec = runtime_spec_tls(endpoints=("/", "/search?q=x", "/health"), tools=RuntimeToolSpec(browser=True))
        t.go(f"/assessment?id={aid}")
        t.page.get_by_label("Runtime specification").fill(spec.model_dump_json())
        t.page.get_by_label("Authorization manifest v2").fill(manifest().model_dump_json())
        t.page.get_by_label("Policy", exact=True).select_option("P3")
        t.page.get_by_role("button", name="Provision and verify").click()
        t.page.get_by_text(re.compile(r"Session dyn_[0-9a-f]+: READY")).and_(t.page.locator(NOT_LIVE)).wait_for(
            timeout=120_000
        )
        t.shot("dynamic-provisioned")
        t.page.get_by_role("link", name="Open session").click()
        t.page.wait_for_url(re.compile(r"/dynamic\?id=dyn_"))
        sid = t.page.url.split("id=", 1)[1]
        t.page.get_by_text("verified").and_(t.page.locator(NOT_LIVE)).first.wait_for(timeout=15_000)
        t.page.get_by_role("button", name="Run / continue").click()
        end = time.monotonic() + 300
        while time.monotonic() < end and D.status(eng, sid)["state"] not in (
            "COMPLETED",
            "COMPLETED_WITH_LIMITATIONS",
            "WAITING_FOR_APPROVAL",
            "BLOCKED",
            "FAILED",
            "STOPPED",
        ):
            time.sleep(1)
        ds = D.status(eng, sid)
        assert ds["state"] in ("COMPLETED_WITH_LIMITATIONS", "COMPLETED", "WAITING_FOR_APPROVAL"), ds["state_reason"]
        ops = {a["operation"]: a["state"] for a in ds["actions"]}
        assert ops.get("browser.observe") == "SUCCEEDED" and ops.get("browser.dom_xss") == "SUCCEEDED"
        assert any(f["finding_class"] == "reflected_xss" and f["status"] == "runtime_confirmed" for f in ds["findings"])
        t.page.reload()
        t.page.get_by_text("runtime_confirmed").and_(t.page.locator(NOT_LIVE)).first.wait_for(timeout=15_000)
        t.shot("dynamic-session-results")
        if ds["state"] == "WAITING_FOR_APPROVAL":
            t.page.get_by_role("button", name="Finish without pending validations").click()
            t.page.get_by_text("Request accepted").and_(t.page.locator(NOT_LIVE)).wait_for(timeout=60_000)
        env_id = ds["environment"]["id"]
        end = time.monotonic() + 60
        while time.monotonic() < end and D.status(eng, sid)["environment"]["state"] != "cleaned":
            time.sleep(1)
        t.go(f"/targets?env={env_id}", "Targets and isolation")
        t.page.get_by_text("safe_test_ca").and_(t.page.locator(NOT_LIVE)).first.wait_for(timeout=15_000)
        t.page.get_by_text("Relay egress probe").and_(t.page.locator(NOT_LIVE)).wait_for()
        t.shot("environment-cleanup-verified")
        conn = eng.conn()
        try:
            left = conn.execute(
                "SELECT count(*) FROM runtime_resources WHERE environment_id=? AND verified_absent=0", (env_id,)
            ).fetchone()[0]
        finally:
            conn.close()
        assert left == 0
        assert t.csp_violations() == []
    finally:
        t.close()
