# Coverage

Coverage answers "what did SAFE actually verify?", with explicit denominators. A requirement that was not verified is
`NOT TESTED`, never a pass.

| State | Meaning |
|---|---|
| `PASS` | Positive verification evidence exists for the requirement in scope |
| `FAIL` | A confirmed finding, or definitive evidence of non-conformance |
| `PARTIALLY VERIFIED` | Some aspects verified, others not; the gaps are listed |
| `NOT TESTED` | In scope but not verified: tool missing, phase failed, discipline not selected, or not implemented in this build |
| `NOT APPLICABLE` | Excluded by an applicability profile or by your recorded decision with a justification |

```bash
safe standards coverage asm_… --catalog owasp-asvs
safe standards coverage asm_… --catalog owasp-asvs --format csv --output asvs-coverage.csv
```

## What to expect in 1.2.0

- **Requirement-level ASVS 5.0.0 verification (since 1.2.0).** SAFE's verification-method inventory
  (`safe standards methods`) names the 23 ASVS 5.0.0 requirements its deterministic scanners can partly check and
  which scanner evidence counts:
  - `FAIL` when a current finding from a listed scanner, of at least medium severity, matches the method (its
    validated CWE, or a listed rule) and you have not dispositioned it as a false positive. Scanner findings are
    unconfirmed until you triage them; the row says so.
  - `PARTIALLY VERIFIED` when the scanner ran successfully over files in a language its rules cover and found
    nothing. A clean scan is **never** `PASS`; the row lists what remains unverified.
  - `NOT TESTED` otherwise, with the reason (no method, scanner failed or partial, stale database, no files in a
    covered language).

  The other 322 requirements stay `NOT TESTED` in every assessment: they need manual, design, configuration or
  dynamic verification. AI findings are **mapped** to ASVS requirements (grounded mapping); a mapping is a
  classification, never a verification. A typical assessment therefore shows a few `FAIL` or `PARTIALLY VERIFIED`
  rows and many `NOT TESTED` rows. That is the honest state, not a failure of the tool.
- **Disciplines that were not selected or not applicable** appear in the plan and the report as `NOT TESTED` with
  the reason.
- **Applicability.** `safe standards exclude` records a `NOT APPLICABLE` decision with a justification of at least
  10 characters. `safe standards uncertain` keeps the requirement in the denominator while you decide.

## Coverage and the release gate

The release policy's `go_requires_verified_fraction` (default 1.0) means an unqualified GO needs every in-scope
requirement verified. Incomplete coverage gives at most `CONDITIONAL GO`, and fewer verified requirements than
`minimum_verified_requirements` gives `INSUFFICIENT EVIDENCE` ([Release gates](release-gates.md)).
