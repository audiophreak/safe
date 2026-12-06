"""AC-M8-01 row 7: the invariant behind measuring confirmed-set consistency without model calls.

In v1, the set of confirmed findings of an assessment cannot depend on real-model output:

* confirmed statuses (``source_confirmed``, ``runtime_confirmed``) are written only by deterministic engine code;
* the AI package never writes, names or upgrades to a confirmed status;
* the runtime proposal loop uses deterministic synthetic providers only and imports no model client;
* the evidence-class mapping never upgrades any model status.

``tools/m8_confirmed_consistency.py`` relies on this. If any assertion here fails (for example because real-model
runtime proposals were enabled), its measurement no longer bounds Deep runs and must not be reported as such.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src" / "safe_framework"
CONFIRMED = ("source_confirmed", "runtime_confirmed")


def _py(pkg: str) -> list[Path]:
    return sorted((SRC / pkg).rglob("*.py"))


def test_the_ai_package_never_names_or_writes_a_confirmed_status() -> None:
    for f in _py("ai"):
        text = f.read_text()
        for status in CONFIRMED:
            assert status not in text, f"{f.relative_to(SRC)} names {status}"
        assert not re.search(r"(INSERT INTO|UPDATE)\s+(dynamic_)?findings\b", text), f.relative_to(SRC)


def test_confirmed_statuses_are_written_only_by_deterministic_engine_code() -> None:
    writers = set()
    for f in sorted(SRC.rglob("*.py")):
        text = f.read_text()
        if re.search(r"(INSERT INTO|UPDATE)\s+(dynamic_)?findings\b", text):
            writers.add(f.relative_to(SRC).parts[0])
    assert writers <= {"dynamic", "scanners", "engine", "store"}, writers


def test_runtime_proposal_providers_are_deterministic_and_import_no_model_client() -> None:
    from safe_framework.dynamic import providers

    for f in _py("dynamic"):
        tree = ast.parse(f.read_text())
        for node in ast.walk(tree):
            names = (
                [a.name for a in node.names]
                if isinstance(node, ast.Import)
                else [node.module or ""]
                if isinstance(node, ast.ImportFrom)
                else []
            )
            for n in names:
                assert not n.startswith(("anthropic", "openai", "safe_framework.ai.providers")), (f.name, n)
    classes = {n for n, v in vars(providers).items() if isinstance(v, type) and n.endswith("Provider")}
    assert classes <= {"SyntheticProvider", "ScriptedProvider"}, classes


def test_no_model_status_maps_to_a_confirmed_evidence_class() -> None:
    from safe_framework.governance.model import ConfirmationClass as C
    from safe_framework.governance.model import classify_ai

    statuses = [
        "model_corroborated",
        "ai_suspected",
        "source_supported",
        "challenge_rejected",
        "verified",
        "confirmed",
        *CONFIRMED,
    ]
    for s in statuses:
        assert classify_ai(s) not in (C.SOURCE_CONFIRMED, C.RUNTIME_CONFIRMED), s


def test_the_runtime_loop_never_reads_ai_findings() -> None:
    """Only post-confirmation correlation in ``dynamic`` touches AI findings, and only to attach runtime evidence to
    them; the loop that decides what is confirmed never reads them."""
    readers = {f.name for f in _py("dynamic") if "ai_findings" in f.read_text()}
    assert readers == {"correlate.py"}, readers
    text = (SRC / "dynamic" / "correlate.py").read_text()
    writes = re.findall(r"UPDATE ai_findings SET ([a-z_]+)=", text)
    assert writes and set(writes) == {"runtime_evidence_json"}, writes
