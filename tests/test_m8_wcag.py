# ruff: noqa: F811 - pytest fixtures imported from the M6 E2E module
"""UI-10 (M8): automated WCAG 2.2 AA audit of the real console export (axe-core, synthetic data only).

axe-core is the version pinned in ``console/package-lock.json`` (already a locked transitive dependency of the
console's lint toolchain; nothing new is installed). Every console route is loaded with seeded synthetic data
in light and dark colour schemes, at desktop and narrow (reflow, 320 CSS px) widths, and audited with the
WCAG 2.0/2.1/2.2 A and AA rule tags. The audit context bypasses the console's CSP only so that the audit script
can be injected; CSP itself is tested by the other console E2E suites.

Automated rules cover roughly a third of WCAG success criteria. The manual part of the audit (keyboard
operation, focus order and visibility, focus not obscured, target size, dragging alternatives, consistent help,
redundant entry, accessible authentication, reflow and text spacing, screen-reader semantics) is recorded in
docs/wcag-2.2-audit.md together with these results.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

import pytest

from tests.m7_fixtures import seed
from tests.test_m6_console_e2e import _reason, browser, svc  # noqa: F401 - fixtures
from tests.test_service import safe

AXE = Path(__file__).resolve().parents[1] / "console" / "node_modules" / "axe-core" / "axe.min.js"
TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]
pytestmark = [
    pytest.mark.slow,
    pytest.mark.skipif(_reason is not None, reason=f"{_reason}: WCAG audit NOT validated"),
    pytest.mark.skipif(not AXE.is_file(), reason="console/node_modules/axe-core missing: WCAG audit NOT validated"),
]


def _routes(aid: str) -> list[tuple[str, str]]:
    return [
        ("/", "Dashboard"),
        ("/new", "New assessment"),
        ("/assessment-list", "Assessments"),
        (f"/assessment?id={aid}", "Assessment"),
        ("/approvals", "Approval queue"),
        (f"/findings?id={aid}", "Findings and evidence"),
        (f"/reports?id={aid}", "Reports & release"),
        (f"/governance?id={aid}", "Risk & remediation"),
        ("/targets", "Targets and isolation"),
        ("/audit", "Audit trail"),
        ("/settings", "Settings"),
        (f"/dynamic?id=dyn_{aid[4:]}", "Dynamic session"),
    ]


def _audit(page: Any) -> list[dict[str, Any]]:
    page.add_script_tag(path=str(AXE))
    res = page.evaluate(
        "async (tags) => { const r = await axe.run(document, {runOnly: {type: 'tag', values: tags},"
        " resultTypes: ['violations']}); return r.violations.map(v => ({id: v.id, impact: v.impact,"
        " help: v.help, tags: v.tags, nodes: v.nodes.slice(0, 5).map(n => n.target.join(' '))})); }",
        TAGS,
    )
    return list(res)


def test_console_wcag22_aa_automated(svc: dict[str, Any], browser: Any, tmp_path: Path) -> None:
    engine = svc["engine"]
    aid = seed(engine, tmp_path)["aid"]
    results: dict[str, list[dict[str, Any]]] = {}
    for scheme in ("light", "dark"):
        for width in (1280, 320):
            ctx = browser.new_context(viewport={"width": width, "height": 900}, color_scheme=scheme, bypass_csp=True)
            page = ctx.new_page()
            try:
                r = safe("open", "--print-url", "--json")  # launch URLs are single-use: one per context
                assert r.returncode == 0, r.stderr
                page.goto(json.loads(r.stdout)["url"])
                page.wait_for_url(svc["url"] + "/", timeout=15_000)
                for path, heading in _routes(aid):
                    page.goto(svc["url"] + path)
                    page.get_by_role("heading", name=heading, exact=False).first.wait_for(timeout=15_000)
                    page.wait_for_load_state("networkidle")
                    page.wait_for_timeout(300)  # data-driven sections settle
                    results[f"{scheme}@{width} {path.split('?')[0]}"] = _audit(page)
            finally:
                ctx.close()
    out = Path(os.environ.get("SAFE_RUNLOG_DIR") or tmp_path) / "m8-wcag-axe.json"
    out.write_text(json.dumps({"tags": TAGS, "axe": AXE.parent.name, "results": results}, indent=1, sort_keys=True))
    violations = {k: [(v["id"], v["impact"], v["nodes"]) for v in vs] for k, vs in results.items() if vs}
    print("M8-WCAG", json.dumps({"pages": len(results), "pages_with_violations": len(violations)}))
    assert violations == {}, json.dumps(violations, indent=1)[:6000]


WIDE = """() => [...document.querySelectorAll('body *')].filter(e => {
  const r = e.getBoundingClientRect();
  if (r.right <= innerWidth + 1 || r.width === 0) return false;
  for (let p = e.parentElement; p; p = p.parentElement) {
    if (['auto', 'scroll', 'hidden'].includes(getComputedStyle(p).overflowX)) return false;
  }
  return true;
}).slice(0, 6)
  .map(e => e.tagName + '.' + String(e.className).slice(0, 80) + ' w=' + Math.round(e.getBoundingClientRect().width))"""


FOCUS_PROBE = """() => {
  const el = document.activeElement;
  if (!el || el === document.body) return null;
  const cs = getComputedStyle(el);
  const r = el.getBoundingClientRect();
  const visible = (cs.outlineStyle !== 'none' && parseFloat(cs.outlineWidth) > 0) || cs.boxShadow !== 'none';
  const cx = Math.min(Math.max(r.left + r.width / 2, 0), innerWidth - 1);
  const cy = Math.min(Math.max(r.top + r.height / 2, 0), innerHeight - 1);
  const top = document.elementFromPoint(cx, cy);
  return {tag: el.tagName, name: (el.getAttribute('aria-label') || el.textContent || el.id || '').trim().slice(0, 40),
          indicator: visible, inView: r.bottom > 0 && r.top < innerHeight,
          obscured: !!top && top !== el && !el.contains(top) && !top.contains(el)};
}"""


def test_console_keyboard_focus_and_reflow(svc: dict[str, Any], browser: Any, tmp_path: Path) -> None:
    """Scripted part of the manual audit: SC 2.1.1/2.1.2 (keyboard, no trap), 2.4.1 (skip link), 2.4.7 (focus
    visible), 2.4.11 (focus not obscured), 1.4.10 (reflow at 320 CSS px), 3.1.1 (language)."""
    engine = svc["engine"]
    aid = seed(engine, tmp_path)["aid"]
    report: dict[str, Any] = {}
    for width in (1280, 320):
        ctx = browser.new_context(viewport={"width": width, "height": 800})
        page = ctx.new_page()
        try:
            r = safe("open", "--print-url", "--json")
            assert r.returncode == 0, r.stderr
            page.goto(json.loads(r.stdout)["url"])
            page.wait_for_url(svc["url"] + "/", timeout=15_000)
            for path, heading in _routes(aid):
                page.goto(svc["url"] + path)
                page.get_by_role("heading", name=heading, exact=False).first.wait_for(timeout=15_000)
                page.wait_for_load_state("networkidle")
                assert page.evaluate("document.documentElement.lang") == "en"
                if width == 320:  # 1.4.10: no two-dimensional scrolling of the page itself
                    overflow = page.evaluate("document.documentElement.scrollWidth - innerWidth")
                    assert overflow <= 1, (path, overflow, page.evaluate(WIDE))
                page.keyboard.press("Tab")
                first = page.evaluate(FOCUS_PROBE)
                assert first and first["name"] == "Skip to main content" and first["indicator"], (path, first)
                seen: list[dict[str, Any]] = []
                for _ in range(60):  # 2.1.1/2.1.2: focus keeps moving through controls; never trapped
                    page.keyboard.press("Tab")
                    f = page.evaluate(FOCUS_PROBE)
                    if f is None:
                        break
                    page.wait_for_timeout(20)
                    f = page.evaluate(FOCUS_PROBE)
                    assert f["indicator"], (path, f)  # 2.4.7
                    assert f["inView"] and not f["obscured"], (path, f)  # 2.4.11
                    seen.append(f)
                assert len(seen) >= 5, (path, len(seen))
                report[f"{width} {path.split('?')[0]}"] = len(seen)
        finally:
            ctx.close()
    out = Path(os.environ.get("SAFE_RUNLOG_DIR") or tmp_path) / "m8-wcag-keyboard.json"
    out.write_text(json.dumps(report, indent=1, sort_keys=True))


def test_status_messages_reach_the_persistent_live_regions(svc: dict[str, Any], browser: Any, tmp_path: Path) -> None:
    """SC 4.1.3: status messages are written into the shell's persistent live regions (announced reliably by
    screen readers, including VoiceOver), not only inserted with their own role."""
    from safe_framework.policy.targets import register_target
    from tests.conftest import make_repo

    engine = svc["engine"]
    path = make_repo(svc["roots"] / "live-app")
    conn = engine.conn()
    try:
        register_target(conn, engine.layout, str(path), "live-app", attested=True)
    finally:
        conn.close()
    ctx = browser.new_context(viewport={"width": 1280, "height": 900})
    page = ctx.new_page()
    try:
        r = safe("open", "--print-url", "--json")
        assert r.returncode == 0, r.stderr
        page.goto(json.loads(r.stdout)["url"])
        page.wait_for_url(svc["url"] + "/", timeout=15_000)
        polite, assertive = page.locator("#safe-live-polite"), page.locator("#safe-live-assertive")
        assert polite.get_attribute("aria-live") == "polite" and assertive.get_attribute("aria-live") == "assertive"
        page.goto(svc["url"] + "/new")
        page.get_by_label("Registered target").select_option("live-app")
        page.locator("#safe-live-polite", has_text=re.compile(r"^Plan ready for live-app")).wait_for(
            state="attached", timeout=15_000
        )
        page.get_by_role("button", name="Register a target…").click()
        page.get_by_label("Repository path").fill("/nonexistent/outside-roots")
        page.get_by_label("Name", exact=True).fill("bad-target")
        page.get_by_role("checkbox", name="I own this application or am authorized to assess it.").check()
        page.get_by_role("button", name="Register", exact=True).click()
        page.locator("#safe-live-assertive", has_text=re.compile(r"\S")).wait_for(state="attached", timeout=15_000)
        # announced once, through the live regions (Next.js keeps its own route announcer outside <main>)
        assert page.locator("main [role=status], main [role=alert]").count() == 0
    finally:
        ctx.close()
