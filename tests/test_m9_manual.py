"""M9 (AC-M9-01): the user manual is complete, its generated reference matches the code, and every `safe` command it
shows exists with the options it shows. Building the manual (Zensical, strict) is a separate validation step."""

from __future__ import annotations

import re
import shlex
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
MANUAL = ROOT / "docs" / "manual"

# docs/milestone-roadmap.md, M9 scope: every chapter the manual must contain (file in docs/manual).
REQUIRED_CHAPTERS = {
    "getting started": "getting-started.md",
    "installation": "installation.md",
    "startup/shutdown": "startup-shutdown.md",
    "console walkthrough": "console.md",
    "CLI reference": "reference/cli.md",
    "architecture": "architecture.md",
    "lifecycle": "lifecycle.md",
    "standards": "standards.md",
    "scanners": "scanners.md",
    "AI providers and model selection": "ai-providers.md",
    "Claude Code integration": "claude-code.md",
    "dynamic testing": "dynamic-testing.md",
    "native macOS testing": "macos-testing.md",
    "web/API testing": "web-api-testing.md",
    "threat modeling": "threat-modeling.md",
    "evidence": "evidence.md",
    "findings interpretation": "findings.md",
    "coverage": "coverage.md",
    "release gates": "release-gates.md",
    "remediation verification": "remediation.md",
    "public-repository security": "public-repository-security.md",
    "resource management": "resource-management.md",
    "troubleshooting": "troubleshooting.md",
    "backup/recovery": "backup-recovery.md",
    "upgrade/uninstall": "upgrade-uninstall.md",
    "extension development": "extension-development.md",
    "tutorials": "tutorials.md",
    "glossary": "glossary.md",
    # added by the M9 assignment
    "configuration": "configuration.md",
    "targets and authorization": "targets-and-authorization.md",
    "known limitations": "limitations.md",
    "release notes": "release-notes.md",
    "configuration reference": "reference/configuration.md",
}


def _nav_files() -> list[str]:
    nav = tomllib.loads((ROOT / "zensical.toml").read_text())["project"]["nav"]
    out: list[str] = []

    def walk(item: Any) -> None:
        if isinstance(item, str):
            out.append(item)
        elif isinstance(item, list):
            for x in item:
                walk(x)
        elif isinstance(item, dict):
            for v in item.values():
                walk(v)

    walk(nav)
    return out


def test_every_required_chapter_exists_and_is_in_the_navigation() -> None:
    nav = set(_nav_files())
    missing = [f"{k} ({f})" for k, f in REQUIRED_CHAPTERS.items() if not (MANUAL / f).is_file() or f not in nav]
    assert not missing, f"manual chapters missing or not in zensical.toml nav: {missing}"
    orphans = sorted(str(p.relative_to(MANUAL)) for p in MANUAL.rglob("*.md") if str(p.relative_to(MANUAL)) not in nav)
    assert not orphans, f"manual pages not in the navigation: {orphans}"


def test_generated_reference_pages_match_the_code() -> None:
    r = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "gen_manual_reference.py"), "--check"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r.returncode == 0, r.stdout + r.stderr


def _commands() -> list[tuple[str, str]]:
    """Every `safe …` line in the manual's ```bash blocks (generated reference pages excluded)."""
    found = []
    for page in sorted(MANUAL.rglob("*.md")):
        if page.parent.name == "reference":
            continue
        for block in re.findall(r"```bash\n(.*?)```", page.read_text(), re.S):
            for line in block.splitlines():
                text = line.strip()
                if text.startswith("safe "):
                    found.append((str(page.relative_to(MANUAL)), text.split("  #")[0].split(" # ")[0].strip()))
    return found


def _tree() -> Any:
    import typer

    from safe_framework.cli.main import app

    return typer.main.get_command(app)


def _options(cmd: Any) -> set[str]:
    opts: set[str] = {"--help"}
    for p in cmd.params:
        opts.update(getattr(p, "opts", []) or [])
        opts.update(getattr(p, "secondary_opts", []) or [])
    return opts


@pytest.mark.parametrize(("page", "line"), _commands())
def test_manual_commands_exist(page: str, line: str) -> None:
    root = _tree()
    tokens = shlex.split(line.replace("…", "x"), posix=True)[1:]
    cmd = root
    path = ["safe"]
    global_opts = _options(root)
    only_global = bool(tokens)
    while tokens and tokens[0].startswith("--") and tokens[0].split("=")[0] in global_opts:
        flag = tokens.pop(0).split("=")[0]
        if flag in ("--state-dir", "--evidence-dir") and tokens and "=" not in flag:
            tokens.pop(0)
    while tokens and getattr(cmd, "commands", None) and tokens[0] in cmd.commands:
        name = tokens.pop(0)
        cmd = cmd.commands[name]
        path.append(name)
    if getattr(cmd, "commands", None) and tokens and not tokens[0].startswith("-") and cmd is not root:
        pytest.fail(f"{page}: `{line}`: `{' '.join(path)}` has no subcommand `{tokens[0]}`")
    known = _options(cmd)
    if cmd is root:
        assert only_global and not tokens, f"{page}: `{line}` does not name a command"
    for t in tokens:
        if t.startswith("--"):
            assert t.split("=")[0] in known, f"{page}: `{line}`: `{' '.join(path)}` has no option {t.split('=')[0]}"


def test_manual_states_the_accepted_limitations_and_ai_honesty() -> None:
    lim = (MANUAL / "limitations.md").read_text()
    for phrase in (
        "Severity",
        "reproducib",
        "declaration-assisted",
        "ASVS",
        "refus",
        "incomplete",
        "not a confirmed vulnerability",
    ):
        assert phrase.lower() in lim.lower(), f"limitations.md does not cover: {phrase}"
    findings = (MANUAL / "findings.md").read_text().lower()
    assert "model agreement is not verification" in findings
    assert "professional security judgment" in (MANUAL / "index.md").read_text().lower()


def _yaml_blocks() -> list[tuple[str, str]]:
    out = []
    for page in sorted(MANUAL.rglob("*.md")):
        text = page.read_text()
        for m in re.finditer(r"```yaml\n(.*?)```", text, re.S):
            out.append((str(page.relative_to(MANUAL)), m.group(1)))
    return out


@pytest.mark.parametrize(("page", "block"), _yaml_blocks())
def test_manual_configuration_examples_validate(page: str, block: str) -> None:
    """Every configuration snippet in the manual is accepted by SAFE's configuration model as written."""
    import yaml

    from safe_framework.config import SafeConfig

    doc = yaml.safe_load(block.replace("<64 hex characters>", "0" * 64))
    if not isinstance(doc, dict) or not set(doc) <= set(SafeConfig.model_fields):
        pytest.skip(f"{page}: not a config.yaml snippet")
    SafeConfig.model_validate(doc)


def _slug(heading: str) -> str:
    text = re.sub(r"[`*_]", "", heading).strip().lower()
    text = re.sub(r"[^\w\s-]", "", text)
    return re.sub(r"[\s]+", "-", text)


def test_manual_internal_links_and_anchors_resolve() -> None:
    bad = []
    for page in MANUAL.rglob("*.md"):
        for m in re.finditer(r"\]\(([^)\s]+)\)", page.read_text()):
            link = m.group(1)
            if link.startswith(("http://", "https://", "mailto:")):
                continue
            path, _, anchor = link.partition("#")
            target = (page.parent / path).resolve() if path else page.resolve()
            if not target.is_file():
                bad.append(f"{page.relative_to(MANUAL)} -> {link} (no such page)")
                continue
            if anchor:
                slugs = {_slug(h) for h in re.findall(r"^#{1,6} (.+)$", target.read_text(), re.M)}
                if anchor not in slugs:
                    bad.append(f"{page.relative_to(MANUAL)} -> {link} (no such heading)")
    assert not bad, bad
