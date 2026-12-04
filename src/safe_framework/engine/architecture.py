"""Detected architecture shown before an assessment starts (UI-02, M8).

The preview is computed from file *names* only — the committed tree of a Git target (``git ls-tree`` from the
object database, the same source the snapshot uses) or a bounded, no-follow walk of a directory target. No target
file is opened or executed, and nothing here influences what is permitted: the engine still decides scope,
scanners and policy. Profile suggestions are heuristics for the owner to confirm, never automatic selections.
"""

from __future__ import annotations

import os
from collections import Counter
from pathlib import Path, PurePosixPath
from typing import Any

from safe_framework.errors import SafeError
from safe_framework.policy.targets import Target, resolve_commit, verify_target

MAX_ENTRIES = 50_000

LANGUAGES = {
    ".py": "Python",
    ".js": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".jsx": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".go": "Go",
    ".rb": "Ruby",
    ".java": "Java",
    ".kt": "Kotlin",
    ".php": "PHP",
    ".rs": "Rust",
    ".cs": "C#",
    ".swift": "Swift",
    ".m": "Objective-C",
    ".c": "C",
    ".cc": "C++",
    ".cpp": "C++",
    ".sh": "Shell",
    ".bash": "Shell",
    ".zsh": "Shell",
}
ECOSYSTEMS = {
    "requirements.txt": "PyPI",
    "pyproject.toml": "PyPI",
    "poetry.lock": "PyPI",
    "uv.lock": "PyPI",
    "Pipfile.lock": "PyPI",
    "package.json": "npm",
    "package-lock.json": "npm",
    "yarn.lock": "npm",
    "pnpm-lock.yaml": "npm",
    "go.mod": "Go",
    "Cargo.lock": "crates.io",
    "Gemfile.lock": "RubyGems",
    "composer.lock": "Packagist",
    "pom.xml": "Maven",
    "build.gradle": "Maven",
    "build.gradle.kts": "Maven",
    "Package.resolved": "SwiftPM",
    "Podfile.lock": "CocoaPods",
}
WEB_HINTS = ("package.json", "requirements.txt", "pyproject.toml", "Gemfile.lock", "composer.lock", "go.mod")


def _component(name: str, files: list[str]) -> dict[str, Any]:
    return {"component": name, "count": len(files), "examples": sorted(files)[:3]}


def detect(paths: list[str]) -> dict[str, Any]:
    """Classify relative paths into languages, dependency ecosystems and deployable components."""
    langs: Counter[str] = Counter()
    ecos: set[str] = set()
    groups: dict[str, list[str]] = {}

    def add(key: str, p: str) -> None:
        groups.setdefault(key, []).append(p)

    for p in paths:
        pp = PurePosixPath(p)
        name, suffix, parts = pp.name, pp.suffix.lower(), pp.parts
        if suffix in LANGUAGES:
            langs[LANGUAGES[suffix]] += 1
        if name in ECOSYSTEMS:
            ecos.add(ECOSYSTEMS[name])
        if name == "Dockerfile" or name.endswith(".Dockerfile") or name == "Containerfile":
            add("Container image build (Dockerfile)", p)
        if name in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
            add("Docker Compose services", p)
        if suffix == ".tf":
            add("Terraform", p)
        if suffix in (".yaml", ".yml") and any(d in ("k8s", "kubernetes", "manifests", "helm") for d in parts[:-1]):
            add("Kubernetes manifests", p)
        if p in ("etc/os-release", "usr/lib/os-release") or p.endswith(("lib/apk/db/installed", "var/lib/dpkg/status")):
            add("Operating-system root filesystem", p)
        if p in {"index.json", "oci-layout"}:
            add("OCI image layout", p)
        if suffix == ".plist" and any(d in ("LaunchAgents", "LaunchDaemons") for d in parts[:-1]):
            add("launchd jobs", p)
        if any(seg.endswith(".app") for seg in parts[:-1]) and name == "Info.plist":
            add("macOS application bundle", p)
        if suffix in (".entitlements",) or name.endswith(".xcodeproj") or any(s.endswith(".xcodeproj") for s in parts):
            add("Xcode project / entitlements", p)
        if suffix in (".sh", ".bash", ".zsh") or (not suffix and parts[:1] == ("bin",)):
            add("Shell scripts", p)
        if suffix in (".html", ".jinja", ".jinja2", ".ejs", ".hbs") or "templates" in parts[:-1]:
            add("Web templates", p)
    components = [_component(k, v) for k, v in sorted(groups.items())]
    macos = any(k in groups for k in ("macOS application bundle", "Xcode project / entitlements", "launchd jobs"))
    web = "Web templates" in groups or any(PurePosixPath(p).name in WEB_HINTS for p in paths)
    suggestions = []
    if macos:
        suggestions.append({"profile": "macos-native-app", "why": "macOS bundle, Xcode project or launchd job files"})
    if web:
        suggestions.append(
            {"profile": "web-asvs-l1", "why": "web templates or a web-application dependency manifest (heuristic)"}
        )
    return {
        "available": True,
        "files": len(paths),
        "languages": [{"language": k, "files": n} for k, n in langs.most_common(10)],
        "ecosystems": sorted(ecos),
        "components": components,
        "suggested_profiles": suggestions,
        "note": "Detected from file names only; heuristic. The owner selects the profile and baselines.",
    }


def _walk(root: Path) -> list[str]:
    out: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        for f in sorted(filenames):
            full = os.path.join(dirpath, f)
            if not os.path.islink(full):
                out.append(os.path.relpath(full, root).replace(os.sep, "/"))
            if len(out) >= MAX_ENTRIES:
                return out
    return out


def preview(target: Target, ref: str = "HEAD") -> dict[str, Any]:
    """Architecture preview for a registered target; never raises (an unavailable preview is reported)."""
    from safe_framework.engine.snapshot import _ls_tree

    try:
        root = verify_target(target)
        if target.kind in ("source_repository", "git_revision"):
            commit = resolve_commit(target, ref)
            paths = [e[4] for e in _ls_tree(root, commit) if e[1] == "blob"][:MAX_ENTRIES]
            source = f"committed tree {commit[:12]}"
        elif root.is_dir():
            paths, source = _walk(root), "directory listing"
        else:
            paths, source = [root.name], "single artifact"
    except (SafeError, OSError, ValueError) as exc:
        return {"available": False, "reason": f"architecture preview unavailable: {type(exc).__name__}"}
    out = detect(paths)
    out["source"] = source
    out["truncated"] = len(paths) >= MAX_ENTRIES
    return out
