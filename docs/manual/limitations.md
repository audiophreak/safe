# Known limitations and accepted risks

SAFE 1.0.0 was accepted for release with the limitations below. They are stated here so that you can decide how much
weight to give each result. The complete record, with the evaluation evidence, is
[`docs/known-limitations.md`](https://github.com/audiophreak/safe/blob/main/docs/known-limitations.md) and the
[M8 closure matrix](https://github.com/audiophreak/safe/blob/main/docs/m8-closure-matrix.md).

!!! warning "What no SAFE result means"
    - **Not assurance.** A completed assessment is not comprehensive assurance, and a `GO` is not a security
      certificate.
    - **Not a confirmed vulnerability.** An AI-supported finding is a hypothesis, never a confirmed vulnerability,
      even when a second model agrees.
    - **Not a substitute for judgment.** SAFE does not replace professional security judgment.

## Results and measurement

- **Severity is approximate (±1 level).**
  - **The accepted measurement.** On an independently authored and reviewed set, SAFE's final severity matched the
    reference exactly on 22 of 31 items (71.0 %) and within one level on 31 of 31. The thresholds were 70 % and
    95 %, so the criterion was met with a **one-item margin**.
  - **Low end unmeasured.** The set had one low reference and no informational one.
  - **Over-rating.** The rubric tends to rate one level high when the deployment is not described: injection, path
    traversal, prototype pollution, and debug mode (rated critical where the owner's reference was medium).
  - **No demonstrated gain.** On the same findings, the unguided proposal scored as well as the rubric.
  - **Earlier measurement.** The independent measurement before the rubric (16/34 exact) and the uncalibrated
    scanner severities (35/52 exact) stay on record as not met.
- **AI finding inventories are not reproducible between runs.** Over three identical runs, the supported-finding
  Jaccard similarity was 0.505. The same weaknesses are found, but extra findings, granularity, CWE labels and lines
  vary.
  - Do not diff AI findings between runs, and do not use them as a baseline.
  - An AI finding missing from a later run is not evidence of a fix.
  - Confirmed findings are unaffected: model output cannot create, upgrade or select them, and their confirmed sets
    were identical across runs (Jaccard 1.0). The consistency requirement was accepted on that condition.
- **ASVS mapping has known gaps.**
  - Grounded mapping met its criterion on the independent set (29/30) but maps only to requirements its retrieval
    offers.
  - When no acceptable requirement is retrieved, it may answer `not_applicable` instead of `unresolved`.
  - It adds secondary ids beside the correct one (id-level precision 86.8 %).
  - A mapping is a classification, not a verification. ASVS requirements stay `NOT TESTED` unless verified.
- **Runtime validation is declaration-assisted.**
  - **Accepted mode.** The accepted acceptance mode, where you declare routes, identities and P5 candidates,
    reached 17/19 on an independently authored replica set.
  - **Autonomous discovery: 10/19** (below threshold). It cannot find routes the application neither links nor
    documents.
  - **Probe limits.** Probes are GET-only; IDOR checks assume SAFE's synthetic-data convention; and SSRF probing
    needs a URL-valued parameter to be marked.
  - **Unexplained blocks.** Two validations in the evaluation were blocked by action bounds; the cause was not
    investigated.
- **Detection effectiveness is measured on synthetic fixtures only.** It is not evidence of general detection
  effectiveness on your code. Logic flaws such as IDOR are expected misses for static tools.
- **One model family.** The AI evaluation used Anthropic models for authoring, review and assessment. No
  cross-vendor review was performed.

## AI operation

- **Provider refusals.** Providers may refuse security-analysis requests. In M8 one architecture request was refused
  (category "cyber").
  - SAFE records refusals, never rewords a request to get around one, and continues with independent units.
  - Phases that depend on a refused unit are not produced. The session is `COMPLETED_WITH_LIMITATIONS`.
- **Incomplete AI phases.** A response truncated at the output-token limit is rejected as invalid output, and it is
  charged. One threat model was lost this way in M8.
  - A missing phase is reported as a limitation, never silently skipped.
  - Review and challenge still ran in every evaluated session.
- **Structured-output limits are enforced by SAFE, not the provider.** Answers that violate SAFE's schemas are
  discarded as invalid output, and their consumption still counts.
- **Financial control depends on facts you verify.** For included credits, SAFE relies on your verification that the
  purchased balance is 0, auto-reload is off and billing is not by invoice. It cannot read your Console.
  - Its ledger is an estimate; the Claude Console is authoritative.
  - `manifest_sha256` in the included-credit record is recorded, but requests are not compared against it.
- **No guided API setup.** Configuring the official API provider is a manual `config.yaml` edit
  ([AI providers](ai-providers.md#configuring-the-official-api-provider)). The metered (paid) billing path was not
  exercised live.
- **Automated Claude Code (`claude -p`) is not supported.** The manual workflow cannot verify which model answered;
  its results are labelled operator-declared.

## Capabilities not in 1.0.0

- **Dynamic testing scope.** Replicas build only from one allowlisted base image (nginx-unprivileged with njs).
  Proposals come from SAFE's deterministic synthetic provider, not a live model. Production testing is limited to
  P1/P2.
- **No native macOS runtime testing** through `safe dynamic`. The I3 VM controls were validated with repository
  tooling only.
- **Not implemented:** requirement-level verification as a separate phase, attack-chain analysis, IAST, fuzzing,
  denial-of-service and load testing, Terraform/Kubernetes/cloud IaC rules, PDF reports, and a backup command.
- **Platform.** macOS on Apple silicon only. Linux and Windows are not supported.

## Accepted security risks

- **Same-user software is out of scope.** Software running as your macOS user can read SAFE's state, evidence and
  tokens, connect to the loopback service and signal processes. Loopback binding and console authentication are not
  a sandbox. One relay case (R-48) is accepted, conditionally, in exactly that scope.
- **No TLS on loopback** (deliberate), so console cookies are not `Secure`. Rate limits are in memory and reset on
  restart.
- **The governance audit chain** detects corruption and unsophisticated edits. An attacker with write access to both
  the database and SAFE's code could re-chain it; exported chain heads anchor it externally.
- **Shareable reports** cannot recognize every private free-text identifier. Review them before sharing.
- **Descendant process tracking is best effort.** A descendant that both leaves its group and is re-parented
  between two scans is not attributable, and SAFE never claims to have terminated what it did not record.
- **Third-party notices** over-include build-only console packages.

## Dependency risk dispositions

Open dependency alerts on the repository are triaged in
[`dependency-alert-triage.md`](https://github.com/audiophreak/safe/blob/main/docs/dependency-alert-triage.md).

- **Status at release.** None was found reachable in shipped or runtime code, except a bounded `wcmatch` scan
  slowdown.
- **Pending upgrades.** Upgrades follow the two-week release-age buffer. `cross-spawn` and Semgrep 1.188.0 become
  eligible on 2026-12-12 and 2026-12-16; `mcp` and `wcmatch` await an upstream Semgrep release.
- **Tracking.** Each disposition has a tracking issue and a review date.
