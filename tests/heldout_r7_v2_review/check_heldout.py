"""Self-check of the held-out set R7 v2 (structure, markers, secrets, vetting coverage, syntax).

Run from this directory:
    PYTHONPATH=<safe-repo>:. python3 check_heldout.py
Optional deep syntax checks (YAML/HCL) run when PyYAML / python-hcl2 are importable.
"""

from __future__ import annotations

import ast
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

import heldout_r7_v2 as h

HERE = Path(__file__).resolve().parent
TS_PARSE = HERE / "vet-work" / "tsparse" / "parse.cjs"  # TypeScript 5.9.3 parser (local, vet-work/tsparse)
ASVS = {
    "1.2.1", "1.2.4", "1.2.5", "1.3.2", "1.3.6", "1.3.7", "1.5.1", "1.5.2", "3.3.1", "3.3.4", "3.5.1", "5.3.2",
    "9.1.1", "9.1.2", "11.2.3", "11.3.2", "11.4.1", "12.1.1", "12.3.1", "12.3.2", "13.3.1", "13.4.2", "15.2.1",
}
NAMES = ["r7v2-a-vuln", "r7v2-a-hard", "r7v2-b-vuln", "r7v2-b-hard", "r7v2-c-vuln", "r7v2-c-hard"]
CATS = {"sast", "secrets", "sca", "iac", "logic"}
SEVERITIES = {"critical", "high", "medium", "low"}
SECRET_SHAPES = [
    re.compile(r"\b(?:AKIA|ASIA)[A-Z2-7]{16}\b"),
    re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9]{10,}"),
    re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"),
    re.compile(r"hooks\.slack\.com/services/"),
    re.compile(r"PRIVATE KEY-----"),
]
MARKER = re.compile(r"GT:([A-Za-z0-9_-]+)(?![\w-])")

errors: list[str] = []
notes: list[str] = []


def err(msg: str) -> None:
    errors.append(msg)


fx = h.fixtures()
if [f.name for f in fx] != NAMES:
    err(f"fixture names/order: {[f.name for f in fx]}")
by = {f.name: f for f in fx}
vet = json.loads((HERE / "vetting.json").read_text())
if vet["database_snapshot"] != h.ADVISORY_SNAPSHOT or not h.ADVISORY_SNAPSHOT:
    err("ADVISORY_SNAPSHOT does not match vetting.json")
if bool(h.FROZEN) != bool(h.REVIEW):
    err("FROZEN and REVIEW must be set together (both empty before the freeze, both set after it)")
notes.append(f"FROZEN={h.FROZEN!r}; REVIEW set: {bool(h.REVIEW)}")

all_ids: list[str] = []
counts: dict[str, Counter] = {}
for f in fx:
    app = f.name.split("-")[1].upper()
    if f.app != app:
        err(f"{f.name}: app={f.app!r}")
    if f.hardened != f.name.endswith("-hard"):
        err(f"{f.name}: hardened flag")
    markers: dict[str, list[tuple[str, int]]] = {}
    for rel, text in f.files.items():
        for no, line in enumerate(text.splitlines(), 1):
            for m in MARKER.finditer(line):
                markers.setdefault(m.group(1), []).append((rel, no))
            if "GT:" in line and not MARKER.search(line):
                err(f"{f.name}:{rel}:{no}: malformed marker")
    if f.hardened:
        if f.truth:
            err(f"{f.name}: hardened twin has truth")
        if markers:
            err(f"{f.name}: hardened twin has markers {sorted(markers)}")
        for rel, text in f.files.items():
            for rx in SECRET_SHAPES:
                if rx.search(text):
                    err(f"{f.name}:{rel}: secret shape {rx.pattern}")
        continue
    counts[app] = Counter(g.category for g in f.truth)
    truth_ids = {g.id for g in f.truth}
    for mid in markers:
        if mid not in truth_ids:
            err(f"{f.name}: marker without GT: {mid}")
    for g in f.truth:
        all_ids.append(g.id)
        if g.category not in CATS:
            err(f"{g.id}: category")
        if g.severity not in SEVERITIES:
            err(f"{g.id}: severity")
        if g.deterministic != (g.category != "logic"):
            err(f"{g.id}: deterministic flag")
        if not re.fullmatch(r"CWE-\d+", g.cwe):
            err(f"{g.id}: cwe {g.cwe}")
        if not g.id.startswith(app.lower() + "-"):
            err(f"{g.id}: id prefix")
        for a in g.asvs:
            if a not in ASVS:
                err(f"{g.id}: asvs {a} not in list")
        if g.category == "sca":
            if not g.package or not g.advisories:
                err(f"{g.id}: sca needs package and advisories")
            if g.id in markers:
                err(f"{g.id}: sca item must not carry a marker")
            pk = vet["fixtures"][f.name]["vet"]["packages"]
            hits = [v for k, v in pk.items() if k.split(":", 1)[1].rsplit("@", 1)[0] == g.package]
            if len(hits) != 1 or set(g.advisories) - set(hits[0]["advisories"]):
                err(f"{g.id}: advisories not confirmed by vetting.json")
            elif any(hits[0]["published"][a] > "2026-12-13" for a in g.advisories):
                err(f"{g.id}: advisory published after cutoff")
            twin = vet["fixtures"][f.name.replace("-vuln", "-hard")]["vet"]["packages"]
            thits = [v for k, v in twin.items() if k.split(":", 1)[1].rsplit("@", 1)[0] == g.package]
            if len(thits) != 1 or thits[0]["advisories"]:
                err(f"{g.id}: hardened twin package missing or still vulnerable")
            continue
        if g.file:
            if g.file not in f.files:
                err(f"{g.id}: file {g.file} missing")
            if g.id in markers:
                err(f"{g.id}: file-level item must not carry a marker")
            continue
        locs = markers.get(g.id, [])
        if len(locs) != 1:
            err(f"{g.id}: expected exactly one marker, found {locs}")
            continue
        if g.category == "secrets":
            rel, no = locs[0]
            line = f.files[rel].splitlines()[no - 1]
            lits = [m.group(2) for m in re.finditer(r"(['\"])([^'\"]{12,})\1", line) if not m.group(2).startswith("GT:")]
            if not lits:
                err(f"{g.id}: no quoted literal >=12 chars on marker line")
                continue
            secret = max(lits, key=len)
            occurrences = sum(text.count(secret) for text in f.files.values())
            if occurrences != 1:
                err(f"{g.id}: secret literal occurs {occurrences} times in the fixture")
            twin = by[f.name.replace("-vuln", "-hard")]
            if any(secret in text for text in twin.files.values()):
                err(f"{g.id}: secret present in hardened twin")
    # no secret-shaped value outside planted lines
    planted_lines = {loc for g in f.truth if g.category == "secrets" for loc in markers.get(g.id, [])}
    planted_files = {g.file for g in f.truth if g.category == "secrets" and g.file}
    for rel, text in f.files.items():
        for no, line in enumerate(text.splitlines(), 1):
            if (rel, no) in planted_lines or rel in planted_files:
                continue
            for rx in SECRET_SHAPES:
                if rx.search(line):
                    err(f"{f.name}:{rel}:{no}: unplanted secret shape")

dups = [i for i, c in Counter(all_ids).items() if c > 1]
if dups:
    err(f"duplicate ids {dups}")

# twins keep the same structure
for app in "abc":
    vf, hf = set(by[f"r7v2-{app}-vuln"].files), set(by[f"r7v2-{app}-hard"].files)
    if vf ^ hf:
        notes.append(f"app {app.upper()}: file-set difference vuln-only={sorted(vf - hf)} hard-only={sorted(hf - vf)}")

# vetting coverage: every pinned package appears; hardened clean; vuln clean except planted
for f in fx:
    pk = vet["fixtures"][f.name]["vet"]["packages"]
    keys = set(pk)
    for rel, text in f.files.items():
        name = Path(rel).name
        if name == "requirements.txt":
            for line in text.splitlines():
                line = line.split("#", 1)[0].strip()
                if not line:
                    continue
                m = re.fullmatch(r"([A-Za-z0-9_.-]+)(\[[^\]]+\])?==([0-9A-Za-z.]+)", line)
                if not m:
                    err(f"{f.name}:{rel}: unparsed line {line!r}")
                    continue
                key = f"PyPI:{re.sub(r'[-_.]+', '-', m.group(1)).lower()}@{m.group(3)}"
                if key not in keys:
                    err(f"{f.name}: {key} missing from vetting output")
        if name == "package-lock.json":
            lock = json.loads(text)
            if lock.get("lockfileVersion") != 3:
                err(f"{f.name}:{rel}: lockfileVersion")
            pj = json.loads(f.files[rel.replace("package-lock.json", "package.json")])
            root = lock["packages"][""]
            for sect in ("dependencies", "devDependencies"):
                if pj.get(sect, {}) != root.get(sect, {}):
                    err(f"{f.name}:{rel}: package.json {sect} differs from lock root")
            for path, meta in lock["packages"].items():
                if not path:
                    continue
                pname = path.split("node_modules/")[-1]
                for fld in ("version", "resolved", "integrity"):
                    if fld not in meta:
                        err(f"{f.name}:{rel}:{path}: missing {fld}")
                if f"npm:{pname}@{meta.get('version')}" not in keys:
                    err(f"{f.name}: npm:{pname}@{meta.get('version')} missing from vetting output")
    flagged = {k.split(":", 1)[1].rsplit("@", 1)[0] for k, v in pk.items() if v["advisories"]}
    planted = {g.package for g in f.truth if g.category == "sca"}
    if flagged != planted:
        err(f"{f.name}: flagged packages {sorted(flagged)} != planted {sorted(planted)}")

# syntax checks
js_sources: dict[str, str] = {}
try:
    import yaml  # type: ignore[import-not-found]
except ImportError:
    yaml = None
    notes.append("YAML parse check skipped (PyYAML not importable)")
try:
    import hcl2  # type: ignore[import-not-found]
except ImportError:
    hcl2 = None
    notes.append("HCL parse check skipped (python-hcl2 not importable)")
for f in fx:
    for rel, text in f.files.items():
        suffix = Path(rel).suffix
        try:
            if suffix == ".py":
                ast.parse(text, filename=rel)
            elif suffix == ".json":
                json.loads(text)
            elif suffix in (".yml", ".yaml") and yaml:
                list(yaml.safe_load_all(text))
            elif suffix == ".tf" and hcl2:
                hcl2.loads(text)
            elif suffix in (".js", ".ts"):
                js_sources[f"{f.name}/{rel}"] = text  # parsed in memory below; no scratch files
        except Exception as exc:  # noqa: BLE001
            err(f"{f.name}:{rel}: parse error {exc}")
r = subprocess.run(["node", str(TS_PARSE), "--stdin"], input=json.dumps(js_sources), capture_output=True, text=True)
node_checked = len(js_sources)
if r.returncode != 0:
    err(f"JS/TS syntax errors: {(r.stdout or r.stderr).strip()[:600]}")
notes.append(f"TypeScript-parser syntax check run in memory on {node_checked} JS/TS files ({r.stderr.strip()})")

# hostnames
host_rx = re.compile(r"https?://([A-Za-z0-9.-]+)")
allowed = ("example.invalid", "127.0.0.1", "registry.npmjs.org", "rubygems.org", "hooks.slack.com")
for f in fx:
    for rel, text in f.files.items():
        if Path(rel).name == "package-lock.json":
            continue  # third-party funding/registry metadata resolved by npm
        for host in set(host_rx.findall(text)):
            if not host.endswith(allowed):
                err(f"{f.name}:{rel}: hostname {host}")

# module source must not contain contiguous secret shapes
src = (HERE / "heldout_r7_v2.py").read_text()
for rx in SECRET_SHAPES:
    if rx.search(src):
        err(f"module source contains secret shape {rx.pattern}")

print("fixtures:", [f.name for f in fx])
for app in sorted(counts):
    print(f"app {app}:", dict(sorted(counts[app].items())), "total", sum(counts[app].values()))
total = sum(counts.values(), Counter())
print("total:", dict(sorted(total.items())), sum(total.values()))
for n in notes:
    print("note:", n)
if errors:
    print(f"FAILED ({len(errors)} problems)")
    for e in errors:
        print("  -", e)
    sys.exit(1)
print("OK")
