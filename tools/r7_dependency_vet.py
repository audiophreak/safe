#!/usr/bin/env python3
"""Vet dependency versions of a synthetic fixture against SAFE's pinned offline advisory database (R7 v2).

The R7 v1 hardened twins failed T2 because their author pinned "fixed" versions that the pinned database still lists
as vulnerable (docs/standalone-readiness-report.md). The v2 plan (docs/r7-v2-effectiveness-validation-plan.md) has
the independent author vet every pinned version with this tool before the corpus is frozen: hardened twins may only
pin versions with no advisory in the snapshot; every dependency ground-truth item of a vulnerable variant must name a
version with at least one advisory, and records the advisory ids.

It runs the pinned osv-scanner binary offline (no network) over a copy of the given manifest files with the newest
installed database snapshot, exactly as SAFE's dependency scanner does, and prints, per package and version, the
advisory ids with their OSV ``published`` dates and the snapshot used. Synthetic fixtures only; never a real
application. Usage:

    python3 tools/r7_dependency_vet.py [--json] MANIFEST [MANIFEST ...]

A manifest's base name must be one osv-scanner recognises (requirements.txt, package-lock.json, ...).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

TOOLS = Path(os.environ.get("SAFE_TOOLS_DIR") or Path.home() / "Library/Application Support/SAFE/tools")


def _newest(base: Path) -> Path:
    versions = sorted(p for p in base.iterdir() if p.is_dir() and not p.name.startswith("."))
    if not versions:
        raise SystemExit(f"nothing installed under {base}")
    return versions[-1]


def _published(db: Path, ids: set[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for eco in sorted((db / "content" / "osv-scanner").iterdir()):
        z = eco / "all.zip"
        if not z.is_file():
            continue
        with zipfile.ZipFile(z) as zf:
            names = set(zf.namelist())
            for a in ids:
                if f"{a}.json" in names and a not in out:
                    out[a] = str(json.loads(zf.read(f"{a}.json")).get("published", ""))[:10]
    return out


def vet(manifests: list[Path]) -> dict[str, object]:
    scanner = _newest(TOOLS / "osv-scanner") / "bin" / "osv-scanner"
    db = _newest(TOOLS / "osv-db")
    with tempfile.TemporaryDirectory(prefix="r7-vet-") as tmp:
        work = Path(tmp)
        src = work / "src"
        for i, m in enumerate(manifests):
            dest = src / str(i) / m.name
            dest.parent.mkdir(parents=True)
            shutil.copyfile(m, dest)
        cache = work / "osvdb" / "osv-scalibr"
        for eco in sorted((db / "content" / "osv-scanner").iterdir()):
            (cache / eco.name).mkdir(parents=True)
            os.symlink(eco / "all.zip", cache / eco.name / "all.zip")
        (work / "osv.toml").write_text("")
        report = work / "report.json"
        args = [
            str(scanner),
            "scan",
            "source",
            "-r",
            "--offline",
            "--offline-vulnerabilities",
            "--no-ignore",
            "--all-packages",
        ]
        args += ["--config", str(work / "osv.toml"), "--format", "json", "--output-file", str(report), str(src)]
        env = {"PATH": "/usr/bin:/bin", "HOME": tmp, "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": str(work / "osvdb")}
        proc = subprocess.run(args, env=env, capture_output=True, text=True, check=False)
        if proc.returncode not in (0, 1) or not report.is_file():
            raise SystemExit(f"osv-scanner failed ({proc.returncode}): {proc.stderr[-800:]}")
        data = json.loads(report.read_text())
    packages: dict[str, dict[str, object]] = {}
    for res in data.get("results") or []:
        manifest = manifests[int(Path(res["source"]["path"]).parent.name)].name
        for p in res.get("packages") or []:
            pkg = p["package"]
            key = f"{pkg.get('ecosystem')}:{pkg['name']}@{pkg.get('version')}"
            ids = sorted({v["id"] for v in p.get("vulnerabilities") or []})
            packages[key] = {"manifest": manifest, "advisories": ids}
    dates = _published(db, {a for v in packages.values() for a in v["advisories"]})  # type: ignore[attr-defined]
    for v in packages.values():
        v["published"] = {a: dates.get(a, "") for a in v["advisories"]}  # type: ignore[attr-defined]
    return {
        "scanner": str(scanner.parent.parent.name),
        "database_snapshot": db.name,
        "note": "Every parsed package is listed; only advisories in this offline snapshot are known.",
        "packages": dict(sorted(packages.items())),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--json", action="store_true")
    ap.add_argument("manifests", nargs="+", type=Path)
    a = ap.parse_args()
    missing = [m for m in a.manifests if not m.is_file()]
    if missing:
        print(f"not a file: {missing}", file=sys.stderr)
        return 2
    res = vet(a.manifests)
    if a.json:
        print(json.dumps(res, indent=1, sort_keys=True))
        return 0
    print(f"osv-scanner {res['scanner']}, database snapshot {res['database_snapshot']}")
    for key, v in res["packages"].items():  # type: ignore[attr-defined]
        adv = ", ".join(f"{x} ({d})" for x, d in v["published"].items()) or "no advisories"
        print(f"{key} [{v['manifest']}]: {adv}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
