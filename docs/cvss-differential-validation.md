# CVSS v4.0: disputed example and differential validation (AC-M2-03 exception, 2026-12-02)

## The disputed published example

| Field | Value |
|---|---|
| Vector | `CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` |
| Published score | 8.2, in the table labelled "v4.0 Base" |
| Source location | https://www.first.org/cvss/v4-0/examples, section "Apache log4j JNDI Command Execution (log4shell) Vulnerability (CVE-2021-44228)", second scenario table (page retrieved 2026-12-02; Last-Modified 2026-10-22). The original page is preserved unmodified in the private artifact directory |
| SAFE score | 9.2 (macrovector `010200`) |
| Reference revision | `FIRSTdotorg/cvss-v4-calculator@c5b0d409ae9f57c44264c6ce5f27d89298e1d32a` |
| Independent reference result | **9.2**, from FIRST's own `cvss_score.js` executed in isolation (below) |
| Explanation | The vector is the highest-severity vector of macrovector `010200`, so its score is the lookup value 9.2. The same vector with `E:P` (macrovector `010210`) scores 8.2 in the reference, and the page publishes that `E:P` variant as 8.2 in its regreSSHion example. The page's "Base 8.2" is the Base+Threat value under a Base label: a publisher error, independently established |

## How the reference was run (reviewed, isolated)

- **Reviewed revision only.** The four FIRST files are executed only if their SHA-256 values equal
  the reviewed revision. `cvss_score.js` contains only function definitions; the three table files
  contain only data.
- **Interpreter.** Apple's JavaScriptCore shell (`jsc`), which has no network or file-write
  bindings.
- **Sandbox.** A deny-by-default Seatbelt profile allows executing only `jsc`, reading only the
  four files, the harness and the corpus, and writing nothing.
- **Isolation proven by a test.** Reading an unlisted file fails and executing `/bin/sh` fails.
- **Harness.** `tests/cvss_reference/harness.js` only builds FIRST's `cvssSelected` object from a
  vector string. It runs inside its own function scope, because the reference assigns undeclared
  globals (`selected`, `value`).
- Expected values come only from this reference, or from rules transcribed by hand from the
  specification. SAFE never generates its own expected answers.

## Differential results (`tests/test_m3_cvss_differential.py`)

| Corpus | Vectors | Mismatches |
|---|---|---|
| Exhaustive Base metrics × Threat (`E` omitted, X, A, P, U) | 524,880 | 0 |
| Seeded random vectors over every Base, Threat, Environmental and Supplemental metric (explicit `X` included) | ≈ 60,000 | 0 |
| Supplemental metrics added to 2,000 Base vectors (score and nomenclature unchanged) | 4,000 | 0 |
| Explicit "Not Defined" for every optional metric vs omitted | 2,000 | 0 |
| Rounding near-ties (unrounded value within 0.01 of .x5) and every severity boundary 0.0/3.9/4.0/6.9/7.0/8.9/9.0/10.0 | from ≈ 165,000 | 0 |
| Invalid vectors (15 rules from the specification: prefix, mandatory, duplicate, order, unknown metric, value, case, base `X`, empty, trailing slash, whitespace, base `S`, bad supplemental, empty string) | 15 | all refused |

Every macrovector, score and severity matches the reference. There are no unexplained mismatches.
The one example-page discrepancy is a publisher error, independently established above.
