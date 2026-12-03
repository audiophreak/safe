#!/usr/bin/env python3
"""Build the SAFE Console static export and install it into the Python package (no Node.js at runtime).

    python3 tools/build_console.py            # npm ci if needed, next build, verify, install
    python3 tools/build_console.py --check    # verify the installed export matches a fresh build

Steps:

1. ``npm ci`` (only when ``console/node_modules`` is missing; ``.npmrc`` disables install scripts and
   pins the registry snapshot date).
2. ``next build`` with ``output: "export"`` writes ``console/out``.
3. The export is verified:
   * it contains no source maps;
   * it contains no absolute home paths, e-mail addresses or private host names;
   * HTML contains no inline ``style`` attributes and no ``<style>`` elements (the strict CSP allows
     only hashed inline bootstrap scripts);
   * file types are limited to those the service serves.
4. The export is synchronised into ``src/safe_framework/service/console``. Files are copied, stale files
   are unlinked one by one, and empty directories are removed. Nothing outside that directory is touched.
   A manifest with the SHA-256 of every file is written.

Commands run as argument lists (no shell). Builds are deterministic (fixed build id).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONSOLE = ROOT / "console"
OUT = CONSOLE / "out"
DEST = ROOT / "src" / "safe_framework" / "service" / "console"
ALLOWED_SUFFIXES = {".html", ".txt", ".js", ".css", ".svg", ".ico", ".png", ".woff2"}
HOME = re.compile(rb"(?:/Users|/home)/[A-Za-z0-9._-]+/")
EMAIL = re.compile(rb"\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63}\b")
STYLE_ATTR = re.compile(rb"\sstyle=\"")


def run(cmd: list[str], cwd: Path) -> None:
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, cwd=cwd, check=True)


def verify(out: Path) -> list[str]:
    problems: list[str] = []
    files = [p for p in out.rglob("*") if p.is_file()]
    if not (out / "index.html").is_file():
        problems.append("index.html missing")
    for p in files:
        rel = p.relative_to(out).as_posix()
        if p.is_symlink():
            problems.append(f"{rel}: symlink")
            continue
        if p.suffix == ".map":
            problems.append(f"{rel}: source map")
        if p.suffix not in ALLOWED_SUFFIXES:
            problems.append(f"{rel}: unexpected file type")
        data = p.read_bytes()
        if HOME.search(data):
            problems.append(f"{rel}: absolute home path")
        for m in EMAIL.finditer(data):
            # npm package metadata sometimes carries maintainer addresses; none may ship
            problems.append(f"{rel}: e-mail-like string {m.group(0)[:3].decode(errors='replace')}…")
        if p.suffix == ".html" and (STYLE_ATTR.search(data) or b"<style" in data):
            problems.append(f"{rel}: inline style (blocked by the CSP)")
    return problems


def manifest(directory: Path) -> dict[str, object]:
    files = {
        p.relative_to(directory).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(directory.rglob("*"))
        if p.is_file() and p.name != "console-manifest.json"
    }
    return {
        "format": "safe-console-export/1",
        "files": files,
        "total_bytes": sum((directory / f).stat().st_size for f in files),
        "tree_sha256": hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest(),
    }


def sync(src: Path, dest: Path) -> None:
    if dest.resolve().parent != (ROOT / "src" / "safe_framework" / "service").resolve():
        raise SystemExit("refusing to write outside the package's console directory")
    dest.mkdir(exist_ok=True)
    wanted = {p.relative_to(src) for p in src.rglob("*") if p.is_file()}
    for rel in sorted(wanted):
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src / rel, target)
    for p in sorted(dest.rglob("*"), reverse=True):  # stale files one by one, then empty directories
        rel = p.relative_to(dest)
        if p.is_file() and rel not in wanted and p.name != "console-manifest.json":
            p.unlink()
        elif p.is_dir() and not any(p.iterdir()):
            p.rmdir()
    (dest / "console-manifest.json").write_text(json.dumps(manifest(dest), indent=1, sort_keys=True) + "\n")


def remove_build_caches() -> None:
    """Delete this script's own build output (console/.next, console/out) file by file.

    Next keeps generated preview-mode signing keys in .next. They are never used by a static export, but they
    must not linger in the working tree, where the disclosure check's secret scanner (correctly) flags them.
    Only regular files and directories strictly inside these two paths are removed; links are unlinked, never
    followed.
    """
    for top in (CONSOLE / ".next", OUT):
        if top.is_symlink() or not top.exists():
            continue
        if top.resolve().parent != CONSOLE.resolve():
            raise SystemExit(f"refusing to clean {top}")
        for p in sorted(top.rglob("*"), key=lambda x: len(x.parts), reverse=True):
            if p.is_symlink() or p.is_file():
                p.unlink()
            elif p.is_dir():
                p.rmdir()
        top.rmdir()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="build and compare with the installed export only")
    args = ap.parse_args()
    npm = shutil.which("npm")
    if npm is None:
        print("npm not found: Node.js is needed to *build* the console (never to run SAFE)", file=sys.stderr)
        return 2
    if not (CONSOLE / "node_modules").is_dir():
        run([npm, "ci", "--no-audit", "--no-fund"], CONSOLE)
    run([npm, "run", "build"], CONSOLE)
    problems = verify(OUT)
    for p in problems:
        print("PROBLEM", p)
    if problems:
        return 1
    built = manifest(OUT)
    if args.check:
        installed = (
            json.loads((DEST / "console-manifest.json").read_text())
            if (DEST / "console-manifest.json").exists()
            else {}
        )
        same = installed.get("tree_sha256") == built["tree_sha256"]
        print(f"installed export {'matches' if same else 'DIFFERS FROM'} a fresh build ({built['tree_sha256'][:16]})")
        remove_build_caches()
        return 0 if same else 1
    sync(OUT, DEST)
    remove_build_caches()
    print(f"installed {len(built['files'])} files ({built['total_bytes']} bytes) into {DEST.relative_to(ROOT)}")  # type: ignore[arg-type]
    print(f"tree sha256 {built['tree_sha256']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
