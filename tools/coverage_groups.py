#!/usr/bin/env python3
"""Branch coverage per security-relevant module group, from a coverage JSON report.

Usage: uv run coverage json -o /tmp/cov.json && python3 tools/coverage_groups.py /tmp/cov.json

Coverage counts statements + branches (as `coverage report` does). Modules that run only inside the
scanner sandbox in a separate process (instrumentation cannot record there) are reported as their
own group, so they are not confused with untested code.
"""

from __future__ import annotations

import json
import sys

GROUPS: dict[str, tuple[str, ...]] = {
    "engine (runner, controller, planner, supervision)": ("engine/", "supervision/"),
    "authorization (targets, manifests, policies, approvals, gateway)": (
        "policy/",
        "schemas/policy.py",
        "schemas/approvals.py",
        "schemas/network.py",
        "schemas/manifest_v2.py",
        "service/security.py",
    ),
    "storage (state store, migrations, catalog store)": ("store/", "standards/store.py"),
    "scanner (adapters, execution, toolchain, findings)": ("scanners/",),
    "AI (adapters, engine, providers, budgets, disclosure)": ("adapters/", "ai/"),
    "runtime and dynamic (isolation, relay, TLS, tools, policy, approvals)": ("runtime/", "dynamic/"),
    "console and local API (routes, read models, serving)": ("service/",),
    "reporting and governance (reports, gate, risk, remediation, audit)": ("reporting/", "governance/"),
}
#: Executed only as sandboxed subprocesses: exercised by tests but not measurable in-process.
SUBPROCESS_ONLY = ("scanners/native_checks.py",)


def main(path: str) -> int:
    files = json.load(open(path))["files"]  # noqa: SIM115 - short-lived CLI
    rows = []
    for name, (prefixes) in GROUPS.items():
        st = cov = 0
        for f, d in files.items():
            rel = f.split("safe_framework/", 1)[-1]
            if not rel.startswith(prefixes) or rel in SUBPROCESS_ONLY:
                continue
            s = d["summary"]
            st += s["num_statements"] + s.get("num_branches", 0)
            cov += s["covered_lines"] + s.get("covered_branches", 0)
        rows.append((name, cov, st))
    sub = [
        (f.split("safe_framework/", 1)[-1], d["summary"])
        for f, d in files.items()
        if f.split("safe_framework/", 1)[-1] in SUBPROCESS_ONLY
    ]
    tot = json.load(open(path))["totals"]  # noqa: SIM115
    print(f"{'group':62} {'covered':>8} {'total':>7} {'percent':>8}")
    for name, cov, st in rows:
        print(f"{name:62} {cov:8d} {st:7d} {100 * cov / st if st else 0:7.1f}%")
    for rel, s in sub:
        print(
            f"{'sandboxed subprocess (not measurable): ' + rel:62} {s['covered_lines']:8d} {s['num_statements']:7d}"
            "   (exercised by real-scanner tests)"
        )
    all_st = tot["num_statements"] + tot.get("num_branches", 0)
    all_cov = tot["covered_lines"] + tot.get("covered_branches", 0)
    sub_st = sum(s["num_statements"] + s.get("num_branches", 0) for _, s in sub)
    sub_cov = sum(s["covered_lines"] + s.get("covered_branches", 0) for _, s in sub)
    print(f"{'overall':62} {all_cov:8d} {all_st:7d} {100 * all_cov / all_st:7.1f}%")
    print(
        f"{'overall excluding sandboxed-subprocess modules':62} {all_cov - sub_cov:8d} {all_st - sub_st:7d} "
        f"{100 * (all_cov - sub_cov) / (all_st - sub_st):7.1f}%"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
