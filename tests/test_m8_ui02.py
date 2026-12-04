# ruff: noqa: F811 - pytest fixtures imported from the M6 E2E module
"""UI-02 (M8): architecture, applicability-profile and baseline review in the new-assessment wizard.

* Unit: the architecture detector classifies file names only (no target file is read) and suggests profiles.
* E2E against the real production export: the wizard shows the detected architecture of a synthetic target,
  suggests the macOS profile, selecting the profile pins its baselines, and the created assessment records the
  pinned catalogs and the profile binding.
"""

from __future__ import annotations

import re
from typing import Any

import pytest

from safe_framework.engine.architecture import detect
from safe_framework.policy.targets import register_target
from safe_framework.standards.descriptors import get_descriptor
from safe_framework.standards.store import CatalogStore
from tests.conftest import make_repo
from tests.test_m6_console_e2e import Tab, _reason, browser, svc  # noqa: F401 - fixtures

FILES = {
    "app/main.py": "print('synthetic')\n",
    "requirements.txt": "flask==3.1.1\n",
    "Dockerfile": "FROM scratch\n",
    "deploy/k8s/web.yaml": "kind: Pod\n",
    "Example.app/Contents/Info.plist": "<plist/>\n",
    "LaunchAgents/com.example.agent.plist": "<plist/>\n",
    "scripts/clean.sh": "#!/bin/sh\n",
}


def test_detector_uses_file_names_only() -> None:
    a = detect(list(FILES))
    comps = {c["component"] for c in a["components"]}
    assert {
        "Container image build (Dockerfile)",
        "Kubernetes manifests",
        "macOS application bundle",
        "launchd jobs",
        "Shell scripts",
    } <= comps
    assert a["ecosystems"] == ["PyPI"]
    assert {s["profile"] for s in a["suggested_profiles"]} == {"macos-native-app", "web-asvs-l1"}
    assert detect([])["components"] == [] and detect([])["suggested_profiles"] == []


@pytest.mark.slow
@pytest.mark.skipif(_reason is not None, reason=f"{_reason}: console E2E NOT validated")
def test_wizard_architecture_profile_and_baseline_review(svc: dict[str, Any], browser: Any) -> None:
    engine = svc["engine"]
    path = make_repo(svc["roots"] / "mac-helper", FILES)
    conn = engine.conn()
    try:
        register_target(conn, engine.layout, str(path), "mac-helper", attested=True)
        store = CatalogStore(engine.layout.state_dir)
        for cid in ("safe-macos-native-baseline", "safe-shell-launchagent-baseline"):
            store.import_packaged(conn, get_descriptor(cid))
    finally:
        conn.close()
    t = Tab(browser, svc["url"])
    try:
        t.go("/new", "New assessment")
        t.page.get_by_label("Registered target").select_option("mac-helper")
        t.page.get_by_label("Mode", exact=True).select_option("simulated")
        review = t.page.get_by_test_id("architecture-review")
        review.get_by_text("launchd jobs").wait_for(timeout=15_000)
        for text in ("Container image build (Dockerfile)", "macOS application bundle", "Kubernetes manifests", "PyPI"):
            assert review.get_by_text(text, exact=False).count() >= 1, text
        assert review.get_by_text(re.compile(r"Suggested macos-native-app")).count() == 1
        review.get_by_label("Applicability profile", exact=True).select_option("macos-native-app")
        baselines = t.page.get_by_test_id("baselines")
        assert baselines.get_by_label(re.compile("safe-macos-native-baseline")).is_checked()
        assert baselines.get_by_label(re.compile("safe-shell-launchagent-baseline")).is_checked()
        t.page.get_by_test_id("plan-baselines").get_by_text(re.compile("profile: macos-native-app")).wait_for(
            timeout=15_000
        )
        t.page.get_by_role("checkbox", name=re.compile("I reviewed this plan")).check()
        t.shot("m8-new-architecture-profile-baselines")
        t.page.get_by_role("button", name="Start assessment").click()
        t.page.wait_for_url(re.compile(r"/assessment\?id=asm_"), timeout=15_000)
        aid = t.page.url.split("id=")[1]
        conn = engine.conn()
        try:
            pins = {
                r[0]: r[1]
                for r in conn.execute(
                    "SELECT catalog_id, version FROM assessment_catalog_pins WHERE assessment_id=?", (aid,)
                )
            }
            prof = conn.execute(
                "SELECT profile_id FROM assessment_profile_bindings WHERE assessment_id=?", (aid,)
            ).fetchone()
        finally:
            conn.close()
        assert pins == {"safe-macos-native-baseline": "1.2.0", "safe-shell-launchagent-baseline": "1.2.0"}
        assert prof is not None and prof[0] == "macos-native-app"
        assert t.csp_violations() == [] and t.unexpected_failures() == [], (t.errors, t.failed)
    finally:
        t.close()
