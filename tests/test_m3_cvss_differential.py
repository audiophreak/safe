"""AC-M2-03 exception resolution: differential testing of SAFE's CVSS v4.0 scorer against FIRST's
reference implementation, executed in isolation (tests/cvss_reference).

Expected answers come only from FIRST's reference code (cvss-v4-calculator at the reviewed
revision) or, for vector validity and severity bands, from rules transcribed by hand from the
CVSS v4.0 specification. SAFE never produces its own expected values here.

Requires ``SAFE_OFFICIAL_ARTIFACTS`` (the reviewed FIRST files) and the JavaScriptCore shell;
otherwise the tests are SKIPPED and reported as not validated.
"""

from __future__ import annotations

import hashlib
import itertools
import os
import random
from pathlib import Path

import pytest

from safe_framework.errors import ValidationFailed
from safe_framework.standards import cvss4
from safe_framework.standards.descriptors import get_descriptor
from safe_framework.standards.models import composite_sha256
from safe_framework.standards.parsers import parse
from tests.cvss_reference.reference import REVISION, RefResult, available, probe_isolation, run_reference

ART = Path(os.environ["SAFE_OFFICIAL_ARTIFACTS"]) if os.environ.get("SAFE_OFFICIAL_ARTIFACTS") else None
_why = "official artifacts not provided (SAFE_OFFICIAL_ARTIFACTS unset)" if ART is None else available(ART)
pytestmark = pytest.mark.skipif(_why is not None, reason=f"{_why}: CVSS differential NOT validated")

# Metric names and values transcribed from the CVSS v4.0 specification, section 7 (independent of
# safe_framework.standards.cvss4.METRICS). Base metrics are mandatory and have no "X".
BASE = [
    ("AV", "NALP"),
    ("AC", "LH"),
    ("AT", "NP"),
    ("PR", "NLH"),
    ("UI", "NPA"),
    ("VC", "HLN"),
    ("VI", "HLN"),
    ("VA", "HLN"),
    ("SC", "HLN"),
    ("SI", "HLN"),
    ("SA", "HLN"),
]
OPTIONAL = [
    ("E", ["X", "A", "P", "U"]),
    ("CR", ["X", "H", "M", "L"]),
    ("IR", ["X", "H", "M", "L"]),
    ("AR", ["X", "H", "M", "L"]),
    ("MAV", ["X", "N", "A", "L", "P"]),
    ("MAC", ["X", "L", "H"]),
    ("MAT", ["X", "N", "P"]),
    ("MPR", ["X", "N", "L", "H"]),
    ("MUI", ["X", "N", "P", "A"]),
    ("MVC", ["X", "H", "L", "N"]),
    ("MVI", ["X", "H", "L", "N"]),
    ("MVA", ["X", "H", "L", "N"]),
    ("MSC", ["X", "H", "L", "N"]),
    ("MSI", ["X", "S", "H", "L", "N"]),
    ("MSA", ["X", "S", "H", "L", "N"]),
    ("S", ["X", "N", "P"]),
    ("AU", ["X", "N", "Y"]),
    ("R", ["X", "A", "U", "I"]),
    ("V", ["X", "D", "C"]),
    ("RE", ["X", "L", "M", "H"]),
    ("U", ["X", "Clear", "Green", "Amber", "Red"]),
]
SUPPLEMENTAL = {"S", "AU", "R", "V", "RE", "U"}
SEED = 20261202

#: The disputed example (AC-M2-03 conditional acceptance), recorded exactly.
DISPUTED = {
    "vector": "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    "published_score": 8.2,
    "published_label": "v4.0 Base",
    "source": "https://www.first.org/cvss/v4-0/examples"
    "#Apache-log4j-JNDI-Command-Execution-log4shell-Vulnerability-CVE-2021-44228 (second scenario table)",
    "safe_score": 9.2,
    "reference_score": 9.2,
    "reference_revision": REVISION,
}


def severity_from_spec(score: float) -> str:
    """Table 22 of the specification: None 0.0, Low 0.1-3.9, Medium 4.0-6.9, High 7.0-8.9, Critical 9.0-10.0."""
    if score == 0.0:
        return "NONE"
    if score <= 3.9:
        return "LOW"
    if score <= 6.9:
        return "MEDIUM"
    if score <= 8.9:
        return "HIGH"
    return "CRITICAL"


def base_vectors() -> list[str]:
    return [
        "CVSS:4.0/" + "/".join(f"{m}:{v}" for (m, _), v in zip(BASE, combo, strict=True))
        for combo in itertools.product(*[vals for _, vals in BASE])
    ]


def random_vectors(n: int, seed: int = SEED) -> list[str]:
    rng = random.Random(seed)
    out = []
    for _ in range(n):
        parts = [f"{m}:{rng.choice(vals)}" for m, vals in BASE]
        for m, vals in OPTIONAL:
            if rng.random() < 0.5:  # include about half the optional metrics, explicit X allowed
                parts.append(f"{m}:{rng.choice(vals)}")
        out.append("CVSS:4.0/" + "/".join(parts))
    return out


@pytest.fixture(scope="module")
def tables() -> cvss4.CvssTables:
    assert ART is not None
    d = get_descriptor("first-cvss-v4-tables")
    parts = {c.name: (ART / c.name).read_bytes() for c in d.components}
    hashes = [(n, hashlib.sha256(b).hexdigest()) for n, b in parts.items()]
    bundle = b"".join(f"/* SAFE component {n} sha256={s} */\n".encode() + parts[n] + b"\n" for n, s in hashes)
    cat = parse(d, bundle, composite_sha256(hashes))
    return cvss4.CvssTables.from_catalog_data(cat.data, source=f"{d.catalog_id}@{d.version}")


def _compare(vectors: list[str], ref: dict[str, RefResult], tables: cvss4.CvssTables) -> list[tuple[str, object]]:
    bad: list[tuple[str, object]] = []
    for v in vectors:
        r = ref[v]
        s = cvss4.score(v, tables)
        if (s.macrovector, s.score) != (r.macrovector, r.score) or s.severity != severity_from_spec(r.score):
            bad.append((v, (s.macrovector, s.score, s.severity, r)))
    return bad


def test_reference_runs_isolated() -> None:
    res = probe_isolation()
    assert res["allowed_script"][0] == 0 and b"ALLOWED-OK" in res["allowed_script"][1]
    assert res["read_unlisted_file"][0] != 0 and b"SAFE-PROBE-CONTENT" not in res["read_unlisted_file"][1]
    assert res["exec_other_binary"][0] != 0


def test_disputed_example_independently_calculated(tables: cvss4.CvssTables) -> None:
    assert ART is not None
    v = DISPUTED["vector"]
    assert isinstance(v, str)
    ref = run_reference(ART, [v, v + "/E:P"])
    assert ref[v].score == DISPUTED["reference_score"] == cvss4.score(v, tables).score == DISPUTED["safe_score"]
    assert ref[v + "/E:P"].score == DISPUTED["published_score"]  # the page's 8.2 is the E:P (Base+Threat) value
    # The original published example is preserved, unedited, in the reviewed artifact.
    page = (ART / "first-cvss-v4-examples.html").read_text("utf-8")
    anchor = page.index('id="Apache-log4j-JNDI-Command-Execution-log4shell-Vulnerability-CVE-2021-44228"')
    section = page[anchor : anchor + 20_000]
    i = section.index(f">{v}<")
    assert "8.2" in section[max(0, i - 600) : i] and "v4.0 Base" in section[max(0, i - 900) : i]


def test_exhaustive_base_and_threat(tables: cvss4.CvssTables) -> None:
    assert ART is not None
    base = base_vectors()
    vectors = base + [f"{b}/E:{e}" for b in base for e in "XAPU"]
    assert len(vectors) == 104_976 * 5
    ref = run_reference(ART, vectors)
    assert _compare(vectors, ref, tables) == []
    for b in base[::997]:  # E:X (explicit) equals E omitted equals E:A (spec: X defaults to the worst case)
        assert ref[b].score == ref[f"{b}/E:X"].score == ref[f"{b}/E:A"].score


def test_environmental_and_supplemental_random(tables: cvss4.CvssTables) -> None:
    assert ART is not None
    vectors = list(dict.fromkeys(random_vectors(60_000)))
    ref = run_reference(ART, vectors)
    assert _compare(vectors, ref, tables) == []
    env = [v for v in vectors if any(f"/{m}:" in v and f"/{m}:X" not in v for m in ("CR", "MAV", "MSI", "MVC"))]
    assert len(env) > 10_000  # the corpus genuinely exercises Environmental metrics


def test_supplemental_metrics_never_change_the_score(tables: cvss4.CvssTables) -> None:
    assert ART is not None
    rng = random.Random(SEED + 1)
    base = rng.sample(base_vectors(), 2000)
    supp = [(m, vals) for m, vals in OPTIONAL if m in SUPPLEMENTAL]
    pairs = [(b, b + "/" + "/".join(f"{m}:{rng.choice(vals[1:])}" for m, vals in supp)) for b in base]
    ref = run_reference(ART, [v for p in pairs for v in p])
    for plain, with_supp in pairs:
        assert ref[plain].score == ref[with_supp].score == cvss4.score(with_supp, tables).score
        assert cvss4.score(with_supp, tables).nomenclature == "CVSS-B"


def test_defaults_and_explicit_not_defined(tables: cvss4.CvssTables) -> None:
    assert ART is not None
    rng = random.Random(SEED + 2)
    base = rng.sample(base_vectors(), 1000)
    explicit = [b + "/" + "/".join(f"{m}:X" for m, _ in OPTIONAL) for b in base]
    ref = run_reference(ART, base + explicit)
    for b, e in zip(base, explicit, strict=True):
        assert ref[b].score == ref[e].score == cvss4.score(e, tables).score == cvss4.score(b, tables).score


def test_rounding_and_severity_boundaries(tables: cvss4.CvssTables) -> None:
    assert ART is not None
    vectors = list(dict.fromkeys(random_vectors(60_000, seed=SEED + 3) + base_vectors()))
    ref = run_reference(ART, vectors)
    ties = [v for v, r in ref.items() if r.raw is not None and abs((r.raw * 10) % 1 - 0.5) < 1e-9]
    near = [v for v, r in ref.items() if r.raw is not None and 0.49 < (r.raw * 10) % 1 < 0.51]
    assert near, "corpus contains no near-tie rounding cases"
    assert _compare(ties + near, ref, tables) == []
    boundaries = {0.0, 0.1, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 10.0}
    seen = {r.score for r in ref.values()} & boundaries
    assert seen >= {0.0, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 10.0}
    for v, r in ref.items():
        if r.score in boundaries:
            assert cvss4.score(v, tables).severity == severity_from_spec(r.score)


# Invalid vectors: each rule transcribed from the specification's vector-string section.
INVALID = {
    "wrong version prefix": "CVSS:3.1/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    "missing prefix": "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    "missing mandatory SA": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N",
    "duplicate metric": "CVSS:4.0/AV:N/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    "out of order": "CVSS:4.0/AC:L/AV:N/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    "unknown metric": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/XX:Y",
    "invalid value": "CVSS:4.0/AV:Q/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    "lower case": "CVSS:4.0/av:n/ac:l/at:n/pr:n/ui:n/vc:h/vi:h/va:h/sc:n/si:n/sa:n",
    "base metric not defined": "CVSS:4.0/AV:X/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    "empty value": "CVSS:4.0/AV:/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    "trailing slash": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/",
    "whitespace": "CVSS:4.0/AV:N /AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    "MSI:S on base SI": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:S/SA:N",
    "supplemental bad value": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/U:Purple",
    "empty": "",
}


@pytest.mark.parametrize("case", sorted(INVALID))
def test_invalid_vectors_are_refused(case: str, tables: cvss4.CvssTables) -> None:
    with pytest.raises(ValidationFailed):
        cvss4.score(INVALID[case], tables)
