# Glossary

**Approval**
: Your decision on one proposed exploit validation. It binds the exact action, target identity, environment and
manifest, expires, can be revoked, and cannot be replayed.

**ASVS**
: OWASP Application Security Verification Standard, version 5.0.0 in this release.

**Assessment (`asm_…`)**
: One durable, resumable evaluation of a target snapshot at a chosen depth.

**Attestation (target)**
: Your recorded statement, at registration (`--attest`), that you own or are authorized to assess the target.

**Attestation (release)**
: A signed statement created by GitHub Actions about how a release file was built (build provenance) or what it
contains (SBOM). You check it with `gh attestation verify`.

**Authorization manifest**
: A YAML document naming what dynamic testing may touch, at which ceiling, until when. Its hash is recorded.

**Challenge**
: An independent AI pass, on a different model, that tests the review's findings and answers the severity rubric.

**COMPLETED_WITH_LIMITATIONS**
: An assessment or session that finished with listed gaps (a missing tool, a refused request, a skipped phase).

**CVSS v4.0**
: The Common Vulnerability Scoring System, version 4.0, scored by SAFE with FIRST's reference tables.

**Depth**
: `quick`, `standard` or `deep`: which scanners run, and which AI phases an AI session runs.

**Disclosure manifest**
: The exact list of what an AI session may send to a provider (chunks, exclusions, redactions, routes, estimate).
Nothing is sent until you approve its hash.

**Established finding**
: A `runtime_confirmed` or `source_confirmed` finding. Only established findings can block a release.

**Evidence class**
: How strongly a finding is established: `runtime_confirmed`, `source_confirmed`, `source_supported`,
`model_corroborated`, `suspected` or `refuted`.

**Grounded mapping**
: ASVS mapping in which SAFE retrieves candidate requirements from the catalog and the model must cite the text it
relies on.

**I2 / I3**
: Isolation classes: I2 is a disposable container replica; I3 is a disposable macOS VM (native observation
sessions: `safe dynamic native-start`, 1.1.0).

**Included credits**
: API credits included with a Claude subscription. SAFE can be authorized to consume only those, under a ceiling,
with additional spending staying USD 0.

**Manual provider**
: The workflow in which you answer SAFE's exported AI requests in your own Claude Code session. Results are
operator-declared.

**NOT TESTED**
: In scope but not verified. Never a pass.

**Operator-declared**
: Provenance of manual AI results: SAFE records what you declare and cannot verify which model answered.

**P1–P5**
: Testing aggressiveness levels, from passive observation (P1) to pre-authorized technique rules (P5).

**Release gate**
: The evidence-based recommendation (GO, CONDITIONAL GO, NO-GO, INSUFFICIENT EVIDENCE, NOT_ASSESSED) under a
versioned policy.

**Replica**
: A SAFE-built, disposable, digest-pinned container copy of the application with synthetic data and no route out.

**Risk acceptance**
: Your time-limited, version-bound decision to accept a finding or failed control. It never changes the finding.

**Route**
: Provider, model and effort for an AI role (`standard_review`, `deep_review`, `complex_reasoning`, `challenge`).

**Rubric (severity)**
: SAFE's registered method for AI severity: CVSS v4.0 base metrics answered by the challenge model, under stated
assumptions, and scored by SAFE.

**Seatbelt**
: The macOS sandbox (`sandbox-exec`) in which SAFE runs scanners without network access.

**Snapshot**
: The hashed copy of a target's committed tree that an assessment analyses.

**Target**
: A registered repository, revision, artifact or container image that you are authorized to assess.
