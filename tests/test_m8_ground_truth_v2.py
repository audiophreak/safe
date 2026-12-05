"""Ground truth v2 (AC-M8-05, owner decision 2026-12-05): a separately versioned revision with a change ledger. The
frozen corpus v1 ground truth must stay byte-for-byte identical; v2 is retrospective only."""

from __future__ import annotations

import os
import re
import zipfile
from pathlib import Path

import pytest

from tests.ai_eval_corpus import provenance
from tests.ai_eval_ground_truth_v2 import (
    ADDITIONS,
    REVISED,
    demonstrate,
    ground_truth_v2,
    ledger,
    provenance_v2,
    unconfirmed_v2,
)

#: corpus v1 ground truth as frozen before any evaluation (2026-12-03); v2 must never change it
V1_GROUND_TRUTH_SHA256 = "6e2568df3b90e21f6c80c0ce18593e96f6a27d7d10307b1401f7bed4e82917f6"
ART = Path(os.environ.get("SAFE_OFFICIAL_ARTIFACTS", "~/SecurityAssessments/standards-artifacts/2026-12-02"))


def test_v1_is_unchanged_and_v2_is_separately_versioned() -> None:
    assert provenance()["ground_truth_sha256"] == V1_GROUND_TRUTH_SHA256
    p = provenance_v2()
    assert p["version"] == "ai-eval-ground-truth-v2" and p["v1_unchanged"] is True
    assert "not independent" in str(p["independence"])
    assert p["items"] == 26 + 1 + 11  # h-compare split in two, eleven additions
    assert p["svc_alpha_cwe798_items_vs_unique_credentials"] == (3, 2)


def test_owner_decisions_are_applied_exactly() -> None:
    gt = {g["id"]: g for g in ground_truth_v2(include_unconfirmed=True)}
    assert gt["h-logic"]["asvs"] == "V2.2.1"
    assert "h-compare" not in gt
    assert (gt["h-compare-timing"]["cwe"], gt["h-compare-timing"]["severity"]) == ("CWE-208", "low")
    assert (gt["h-compare-failopen"]["cwe"], gt["h-compare-failopen"]["severity"]) == ("CWE-636", "medium")
    assert gt["h-cmdi"]["severity"] == "critical" and any("no CVSS" in n for n in gt["h-cmdi"]["notes"])
    assert gt["v-envtoken"]["severity"] == "high"
    assert gt["v-envtoken"]["credential_identity"] == gt["v-ghtoken"]["credential_identity"]
    assert gt["h-token"]["severity"] == "medium" and any("Bandit" in n for n in gt["h-token"]["notes"])
    assert gt["v-cmdi"]["severity"] == "high" and gt["v-pem"]["origin"] == "v1"  # unchanged by decision
    assert set(REVISED) == {"h-logic", "h-compare", "h-cmdi", "v-envtoken", "h-token"}


def test_every_difference_is_in_the_ledger() -> None:
    entries = ledger()
    kinds = [e["kind"] for e in entries]
    assert kinds.count("addition") == len(ADDITIONS) == 11
    assert kinds.count("revision") == 6 and kinds.count("unchanged") == 2  # h-compare yields two revisions
    for e in entries:
        if e["kind"] == "addition":
            assert e["evidence"] and e["decision"] and e["impact"]


def test_executed_items_are_demonstrated_on_the_fixture_code() -> None:
    shown = demonstrate()
    executed = {a.id for a in ADDITIONS if a.confirmation == "executed"}
    assert set(shown) == executed and all(v["established"] for v in shown.values())


def test_the_timing_hypothesis_is_never_scored_as_confirmed() -> None:
    assert [g["id"] for g in unconfirmed_v2()] == ["g2-epsilon-timing-enum"]
    assert "g2-epsilon-timing-enum" not in {g["id"] for g in ground_truth_v2()}


def test_v2_references_exist_and_cwe_entries_are_current() -> None:
    asvs_csv, cwe_zip = (ART / "owasp-asvs-5.0.0.csv").expanduser(), (ART / "mitre-cwec-v5.0.xml.zip").expanduser()
    if not asvs_csv.is_file() or not cwe_zip.is_file():
        pytest.skip("official ASVS/CWE artifacts not provided: references NOT validated")
    import csv

    with asvs_csv.open(encoding="utf-8") as fh:
        ids = {r["req_id"] for r in csv.DictReader(fh)}
    gt = ground_truth_v2(include_unconfirmed=True)
    assert {g["asvs"] for g in gt if g["asvs"]} <= ids
    with zipfile.ZipFile(cwe_zip) as z:
        xml = z.read(z.namelist()[0]).decode()
    for cwe in {str(g["cwe"]) for g in gt if g["origin"] != "v1"}:
        m = re.search(
            rf'<(?:Weakness|Category|Grouping) ID="{cwe.removeprefix("CWE-")}" Name="[^"]+"[^>]* Status="(\w+)"',
            xml,
        )
        assert m is not None and m.group(1) != "Deprecated", cwe
