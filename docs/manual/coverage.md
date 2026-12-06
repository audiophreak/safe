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

## What to expect in 1.0.0

- **Few verified ASVS requirements.** Requirement-level verification is not implemented as a separate phase:
  static scanners and SAFE's deterministic checks produce verification results for the controls they can test. AI
  findings are **mapped** to ASVS requirements (grounded mapping), but a mapping is a classification, not a
  verification. Most ASVS requirements therefore remain `NOT TESTED` for a typical assessment. That is the honest
  state, not a failure of the tool.
- **Disciplines that were not selected or not applicable** appear in the plan and the report as `NOT TESTED` with
  the reason.
- **Applicability.** `safe standards exclude` records a `NOT APPLICABLE` decision with a justification of at least
  10 characters. `safe standards uncertain` keeps the requirement in the denominator while you decide.

## Coverage and the release gate

The release policy's `go_requires_verified_fraction` (default 1.0) means an unqualified GO needs every in-scope
requirement verified. Incomplete coverage gives at most `CONDITIONAL GO`, and fewer verified requirements than
`minimum_verified_requirements` gives `INSUFFICIENT EVIDENCE` ([Release gates](release-gates.md)).
