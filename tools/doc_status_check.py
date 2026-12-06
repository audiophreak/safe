#!/usr/bin/env python3
"""AC-M11-05: documentation statuses agree with each other.

Checks (each failure is printed; exit 1 when any):
1. Every requirement row in docs/requirements-traceability.md whose status is still ``Designed``, ``Partial`` or a
   bare ``Implemented`` carries an explicit decision marker (deferred, de-scoped, qualified, accepted limitation,
   not delivered with an owner decision requested, or a pending measurement named by an M11 criterion).
2. A criterion that docs/acceptance-criteria.md records as met is not listed as open in a PROJECT-STATUS.md
   milestone row.
3. The traceability header is not older than the latest milestone it describes (no "M6"-era header).

    python3 tools/doc_status_check.py
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MARKERS = re.compile(
    r"(?i)deferred|de-scoped|qualif|accepted limitation|owner scope decision|not delivered|optional enhancement|"
    r"measured in AC-M11"
)


def check() -> list[str]:
    problems: list[str] = []
    trace = (ROOT / "docs" / "requirements-traceability.md").read_text()
    for line in trace.splitlines():
        cells = [c.strip() for c in line.split("|")]
        if len(cells) < 7 or not re.match(r"^[A-Z]{2,5}-", cells[1]):
            continue
        status = cells[5]
        if re.match(r"^(\*\*)?(Designed|Partial|Implemented)\b", status) and not MARKERS.search(status):
            problems.append(f"traceability {cells[1]}: status '{status[:60]}' has no recorded decision")
    if "Status (2026-12-02, M6)" in trace:
        problems.append("traceability header still describes M6")
    ac = (ROOT / "docs" / "acceptance-criteria.md").read_text()
    met = set(re.findall(r"^\| (AC-M\d+-\d+[a-z]?) \|[^\n]*\*\*Met", ac, re.M))
    status = (ROOT / "PROJECT-STATUS.md").read_text()
    for line in status.splitlines():
        if re.match(r"^\| M\d+ state \|", line):
            for crit in re.findall(r"(AC-M\d+-\d+)[^;|]{0,40}?\bopen\b", line):
                if crit in met:
                    problems.append(f"PROJECT-STATUS lists {crit} as open, acceptance-criteria records it met")
    return problems


def main() -> int:
    problems = check()
    for p in problems:
        print(f"FAIL {p}")
    print(f"::safe-result:: doc_status_problems={len(problems)}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
