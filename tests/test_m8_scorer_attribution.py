"""M8 scorer: one-to-one attribution, the final evidence-supported severity rule and denominator integrity, on
synthetic findings (no SAFE home needed)."""

from __future__ import annotations

from tests.ai_eval_score import one_to_one

G1 = {"id": "g1", "file": "app.py", "line": 10, "cwe": "CWE-338", "severity": "high"}
G2 = {"id": "g2", "file": "app.py", "line": 12, "cwe": "CWE-204", "severity": "low"}


def ai(fid: str, line: int, cwe: list[str], sev: str, status: str = "ai_suspected") -> dict[str, object]:
    return {
        "_source": "ai",
        "id": fid,
        "path": "app.py",
        "start_line": line,
        "end_line": line,
        "evidence": [],
        "cwe": cwe,
        "proposed_severity": sev,
        "status": status,
        "requirements": {"proposed": []},
    }


def static(fid: str, line: int, cwe: list[str], sev: str, kind: str = "suspected_vulnerability") -> dict[str, object]:
    return {
        "_source": "static",
        "id": fid,
        "path": "app.py",
        "start_line": line,
        "end_line": line,
        "cwe": cwe,
        "severity": sev,
        "kind": kind,
    }


def test_one_finding_never_satisfies_two_items() -> None:
    only = [ai("a1", 11, ["CWE-338"], "medium")]
    got = one_to_one([G1, G2], only)
    assert list(got) == ["g1"]  # the window would match both items; one-to-one gives it to the CWE match


def test_cwe_match_beats_proximity() -> None:
    near_wrong = ai("a1", 10, ["CWE-204"], "low")
    far_right = ai("a2", 13, ["CWE-338"], "medium")
    got = one_to_one([G1], [near_wrong, far_right])
    assert got["g1"]["id"] == "a2"


def test_final_severity_prefers_stronger_evidence_then_deterministic_at_equal_evidence() -> None:
    scanner = static("s1", 10, ["CWE-338"], "low")
    model = ai("a1", 10, ["CWE-338"], "high")
    # equal evidence (both suspected), same CWE: the deterministic finding's severity stands (no AI override)
    assert one_to_one([G1], [scanner, model], final=True)["g1"]["id"] == "s1"
    # engine-verified source support outranks a suspected scanner finding
    supported = ai("a2", 10, ["CWE-338"], "high", status="source_supported")
    assert one_to_one([G1], [scanner, supported], final=True)["g1"]["id"] == "a2"
    # a source-confirmed SAFE check outranks everything below it
    confirmed = static("s2", 10, ["CWE-338"], "medium", kind="source_confirmed")
    assert one_to_one([G1], [supported, confirmed], final=True)["g1"]["id"] == "s2"


def test_refuted_findings_are_never_attributed() -> None:
    rejected = ai("a1", 10, ["CWE-338"], "high", status="challenge_rejected")
    assert one_to_one([G1], [rejected], final=True) == {}


def test_consistency_verdict_is_the_approved_metric_and_item_jaccard_is_secondary() -> None:
    from tests.ai_eval_score import consistency

    def run(items: list[str]) -> dict[str, object]:
        return {
            "target": "svc-beta",
            "depth": "deep",
            "provider": "anthropic_api",
            "review_models": ["m"],
            "review_requests_completed": 1,
            "ai_items_found": items,
            "ai_supported_keys": [],
        }

    two = consistency([run(["a", "b"]), run(["a", "b"])])
    assert two[0]["jaccard_items_mean"] == 1.0 and two[0]["meets_threshold"] is False  # needs 3 runs
    assert two[0]["registered_item_status"].startswith("INSUFFICIENT EVIDENCE")
    three = consistency([run(["a", "b"]), run(["a", "b"]), run(["a", "c"])])
    assert three[0]["jaccard_items_mean"] == round((1 + 1 / 3 + 1 / 3) / 3, 3) and three[0]["meets_threshold"] is False
    assert three[0]["registered_item_status"] == "NOT MET"
    # a perfect item Jaccard is never reported as meeting the approved (confirmed-set) metric (closure matrix row 7)
    perfect = consistency([run(["a", "b"])] * 3)[0]
    assert perfect["jaccard_items_mean"] == 1.0 and perfect["registered_item_status"] == "MET"
    assert perfect["status"].startswith("INSUFFICIENT EVIDENCE") and perfect["meets_threshold"] is False
    assert perfect["confirmed_set_jaccard"] is None
    assert consistency([run(["a"])]) == []
    # empty result sets never produce a perfect score (owner rule 2026-12-05)
    empty = consistency([run([]), run([]), run([])])
    assert empty[0]["jaccard_items_mean"] is None and empty[0]["registered_item_status"].endswith(
        "(no pair with findings to compare)"
    )
    assert empty[0]["meets_threshold"] is False and empty[0]["pairs_excluded_both_empty"] == 3
    mixed = consistency([run(["a"]), run(["a"]), run(["a"]), {**run(["a"]), "review_prompts": ["safe.ai_review.v2"]}])
    assert {c["runs"] for c in mixed} == {3}  # a different prompt version is a different configuration
