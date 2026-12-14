# Known limitations and open security concerns (M1–M11, v1.1.0; standalone readiness program, 1.2.0)

Status as of 2026-12-03. Each item states what is true today; none is hidden behind a capability
claim. Items marked **[future]** are planned for a later milestone.

## Capability limitations

1. **Static analysis only (M3).** `--static` runs sandboxed deterministic scanners (secrets, SCA,
   SAST, SBOM, Git-history secrets (M7), macOS/shell/launchd configuration checks). AI review (M4)
   and dynamic testing (M5) are separate sessions. Release decisions are evaluated on demand
   (`safe gate`, M7); the stored outcome field stays `NOT_ASSESSED`. Detection was measured only on SAFE's synthetic fixtures
   (m3-implementation §3), and no general detection rate is claimed. **Since 1.2.0 (R4)** 23 ASVS 5.0.0
   requirements receive requirement-level results from deterministic scanner evidence (FAIL, or at most PARTIALLY
   VERIFIED from a clean scan; see the 1.2.0 section); the other ASVS requirements and the other official catalogs
   stay NOT TESTED. SAFE-authored controls receive check results; partial checks never yield PASS.
1a. **Scanner containment** depends on macOS Seatbelt (`sandbox-exec`, deprecated by Apple).
   Residual limits per ADR-0020: file metadata is readable, memory is uncapped, and a process that
   clears its environment and detaches can escape the sweep. On other platforms scanners stay
   disabled. Since M8 an enforcement probe must show the kernel actually denies out-of-profile access
   before any scanner runs (ADR-0036); alternatives are evaluated in docs/sandbox-alternatives.md.
1b. **Coverage gaps by design (M3):**
   - No Xcode analyzer (it would build the target).
   - The offline vulnerability database is a dated snapshot.
   - **TOOL-04** (Git-history secret scanning) is implemented in M7 (ADR-0032) for repository targets.
     Artifact and image targets report it NOT TESTED. The view is limited to 256 MiB and 200,000 blobs;
     truncation yields `partial`.
   - **TOOL-05 (M8, ADR-0033).** Implemented:
     - OS packages in root filesystems and OCI image layouts (Alpine, Debian, Ubuntu) matched offline;
     - image runtime-configuration checks;
     - Dockerfile, Compose, Kubernetes and Terraform rules.

     Not covered, and reported UNSUPPORTED (never clean):
     - RPM-based and unknown distributions;
     - Windows images and non-OCI archive formats.

     A distribution database older than 7 days gives PARTIAL. Not matched: images in registries (SAFE
     scans only local OCI layouts and never pulls).
2. **AI providers (status 1.1.0).** Operational: the offline **fake** provider (deterministic stub, labelled SIMULATED,
   not AI analysis), the owner-operated **manual** workflow, and the official **API** adapter, validated live in the M8
   Stages C–E (57 requests on included credits) and used once in an operational run before M10 was suspended. The
   **Claude Code** adapter is implemented but disabled and not live-validated (deferred scope, owner decision
   2026-12-06). Metered (paid) API spending stays disabled by default and was never exercised live. Model-directed
   effectiveness of AI review is measured only on SAFE's synthetic corpora (docs/m8-evaluation-report.md).
2a. **AI trust boundary residuals.**
   - Redaction is pattern-based, so unknown secret formats can pass. The **scanner-flagged** lines
     are always redacted.
   - Injection markers are heuristic. Subtle injection that misleads a model is not detected; it can
     cause false negatives, but it cannot grant authority.
   - Citations prove only that the quoted text exists at the cited lines, not that the weakness is
     real.
   - The manual workflow cannot verify which model answered. For Stage A, SAFE's evaluation tooling reads
     model, effort, context and refusal metadata from Claude Code's local session records, but those are
     operator-side records, not provider attestations (ADR-0039).
   - Provider-side cancellation of an in-flight request is not guaranteed (LC-12). The local Claude
     Code process group is terminated; an API request ends at its timeout.
   - USD limits are SAFE estimates, never provider-enforced caps, and SAFE has no billing
     reconciliation (`verified_billed_usd` is always empty).
   - Provider retention terms apply (Fable 5.2: 30 days, no ZDR).
   - Not implemented in M4: attack-chain analysis, requirement-level (ASVS) verification and
     remediation verification. AI findings are never "verified" and carry no CVSS.
2b. **Dynamic testing (M5, completed in M6).**
   - Runs only against SAFE-built isolated container replicas (container_i2) of web/API targets,
     over HTTP or HTTPS (SAFE's per-environment test CA), or against manifest-named staging
     destinations.
   - Browser checks (Playwright driving SAFE's containerized Chromium) and OWASP ZAP (baseline and
     active scan) run **only inside isolated replicas**:
     - they are refused for production and unavailable for staging, because SAFE cannot contain them
       there;
     - ZAP alerts stay *suspected* until SAFE reproduces them;
     - ZAP does not validate the replica's certificate (contained by the network).
   - Chrome forces HTTPS for host names under HSTS-preloaded TLDs (for example a single-label `app`
     or `dev`). Choose another service alias for plain-HTTP replicas.
   - **Not available:**
     - fuzzing and AI adversarial suites;
     - HTTPS for staging/production destinations without an explicit trust entry: the system trust
       store is not used;
     - native exploit validation. Native runtime testing runs in the owner-provisioned I3 Tart VM
       (docs/m8-vm-owner-guide.md) and is exercised only on SAFE's synthetic native app.
   - Proposals come from the deterministic **synthetic** provider. The adaptive workflow is
     demonstrated, not real-model effectiveness.
   - Detection was measured only on SAFE's reference applications: 7/7 planted conditions on the
     vulnerable fixture and none on the hardened twin, plus the browser canary over HTTP and HTTPS.
2c. **container_i2 residuals.**
   - The boundary is shared-kernel container isolation inside Docker Desktop's Linux VM, not a VM
     per target.
   - No container has an outbound route; SAFE reaches replicas through a `docker exec` relay (M6;
     R-44 mitigated). While a session runs, another process of the same macOS user can connect to the
     relay's loopback port (R-48; same-user malware is outside the defended boundary).
   - Docker is shared with the owner's other projects. SAFE touches only label-verified objects of
     its own installation. Tool images (`safe.tool` label) survive environment cleanup and are
     removed with `safe runtime tools remove`.
   - The pinned base image and tool images are used only if already present (`--pull never`).
   - Provider-side and kernel-level escape risks are out of scope.
2d. **SAFE Console.** Settings that change providers, budgets or billing authorizations are CLI-only (owner
    commands); the console shows them. Native runtime sessions, backups and purges are CLI-only. Accessibility was
    audited against WCAG 2.2 AA in M8 (docs/wcag-2.2-audit.md); not tested with a screen reader by a disabled user.

3. **Assessment-level approvals** (`WAITING_FOR_APPROVAL` on the assessment, `safe approve/reject`) are a reserved
   state: no code path requests one, by design (M11 decision G-20). Approvals that exist and are enforced: the AI
   disclosure-manifest approval (bound to its hash), included-credit authorizations bound to one manifest, owner
   re-approval after an AI replan, and exploit-validation approvals for dynamic sessions (CLI and console).
4. **Snapshots** contain committed content only; Git LFS objects are snapshotted as pointer files;
   submodules are recorded but not fetched; symlinks are recorded but not materialized.
5. **SAFE Console** replaced the M1 temporary monitoring page in M6 (see 2d for its gaps).
6. **Resource limits.** Scanner tools run with CPU-time, file-size, open-file and output limits and, since M11, a
   resident-memory limit for the tool's whole process tree (sampled each second; macOS does not enforce RLIMIT_AS);
   any limit reached makes the scan a tool error, never clean. Disk safeguards apply to every assessment. Not
   implemented: macOS memory-pressure *pausing* (optional, backlog). Sleep prevention is opt-in and
   assessment-scoped (RES-02).
7. **JSON Schemas** are generated for the interchange models (`safe schemas`, `schemas/`); Pydantic stays the source of
   truth, and the report format is validated against `safe-report/1` (and official SARIF 2.1.0 when installed).
8. **No JSONL mirror of the event log**: the SQLite event log is the single source (accepted design; backups copy it
   consistently).
9. **No LaunchAgent and no background service** are installed. Data operations exist since M11: `safe backup
   create/verify/restore` (online SQLite backup, SHA-256 manifest; restore quarantines the previous data) and owner-only
   `safe assessment purge` (evidence moved to the quarantine, record kept and marked). Emptying the quarantine is the
   owner's own action. Migrations run automatically, with a backup, when SAFE opens the database.
10a. **Targets, policies and approvals** are operational for web/API replicas, staging and production-class
    destinations (M5–M7) and, since M11, for native macOS runtime observation in a disposable I3 VM
    (`safe dynamic native-start/native-run`). Native exploit validation and GUI automation are deferred (owner
    decision 2026-12-06).
10b. **Official standards catalogs are imported only by the owner** (`safe standards import`), from
    files acquired with the reviewed fetcher or with `--fetch`. Ten descriptors are hash-pinned
    (m2-requirements-reconciliation §2). Limitations: the CWE, CWE Top 25, FIRST examples and MASVS
    release-asset URLs are mutable publisher URLs, so a changed file is refused rather than updated
    silently. Neither OWASP, MITRE nor FIRST publish checksums or signatures, so a matching SHA-256
    shows SAFE has the reviewed file, not that the publisher signed it. Top 10 2025 and API Top 10
    2023 are category lists only (no requirement-level coverage). WSTG 4.2 contains one ambiguous
    official id. CWE Top 25 is membership only (no ranks). FIRST's reference JavaScript was reviewed,
    not executed; 63 of 64 published example scores match and the 64th is a proven page error.
10d. **SAFE-authored baselines** (native macOS; shell scripts and launchd jobs) are SAFE's own
    content, not official standards and not Apple or OWASP certification. Version 1.2.0 implements the
    independent AC-M3-11 review (docs/ac-m3-11-change-matrix.md); 1.1.0 stays reproducible. Only SIGN-3 and
    SIGN-4 have `full` checks; most controls need dynamic or manual verification.
10e. **CWE classifications** of findings are validated against the pinned CWE catalog when findings are created (M3,
    AC-M3-10); unknown CWEs are recorded as such, never silently accepted.
10c. **CWE XML hardening** uses the standard-library parser with DTD/entity declarations refused
    before parsing (no `defusedxml` dependency). **[accepted for M2]**

## Security limitations

10. **Same-user malware is out of scope.** Software running as your macOS user can read the state
    database (sessions, CSRF tokens), the CLI token file and evidence, connect to the loopback
    service and signal processes. Loopback binding and browser authorization are not a sandbox.
11. **Descendant tracking is best effort.** Descendants are recorded by ancestry scans every
    200 ms. A descendant that both leaves its worker's process group *and* is re-parented (its
    parent exits) between two scans is not attributable to SAFE and will not be terminated. SAFE
    never claims complete termination for processes it did not record; stop verifies only recorded
    processes.
12. **Identity validation** relies on kernel start times with microsecond (macOS) or clock-tick
    (Linux) resolution and on the boot session id. A PID reused within the same microsecond for
    the same user is theoretically indistinguishable (not considered practical).
13. **Filesystem races**: SAFE-controlled reads/writes walk directories with `O_NOFOLLOW` from a
    directory descriptor; registration-time checks of the *target repository* are re-validated
    (device/inode) before use but Git itself reads the live repository during snapshotting. A
    same-user attacker swapping objects inside `.git` during the snapshot is out of scope (10).
14. **Browser history**: the launch URL (with an already-consumed, short-lived token in its
    fragment) may remain in history if JavaScript is disabled; the token is single use and expires
    in 120 s. `safe open` passes the URL to `/usr/bin/open` as an argument, visible to same-user
    processes for that instant.
15. **No TLS on loopback** (deliberate; local-hosting §1). Cookies are therefore not `Secure`.
16. **Rate limiting** is per principal and in memory; it resets on service restart.
17. **Linux** paths (procfs, XDG state) are implemented and type-checked but were **not executed**
    in M1: hosted CI did not run (no push authorized). **Update:** hosted CI has run the test suite on
    Ubuntu and macOS since 2026-12-03 (green at every milestone since). Linux remains **not a supported
    platform** in v1.0.0 (the scanner sandbox is macOS-only).

## Process limitations

18. **AC-M1-10** was partially met in M1 (CI defined but not run). **Resolved:** hosted CI has run and is
    green at the milestone gates since 2026-12-03.
19. The M0 Fable probe (one `claude -p` call before metered usage was authorized) is recorded as a
    process deviation; whether it was billed could not be verified by SAFE.

## M7 limitations (2026-12-03)

- **Reports.**
  - No PDF (it would need a substantial new dependency).
  - SARIF validation uses the official schema from SAFE's toolchain; without it, exports record
    "not performed".
  - Shareable reports cannot recognise every private free-text identifier, so review them before sharing
    (R-54).
- **Release decisions** are evidence-bound and policy-bound statements about what was tested, not
  assurance.
  - The default policy requires complete verified coverage for an unqualified GO, so most real
    assessments are CONDITIONAL GO at best. That is intentional.
  - Synthetic test catalogs never count as verification.
- **Governance audit chain.** It detects corruption and unsophisticated edits, but an attacker with write
  access to both the database and SAFE's code can re-chain it (R-53). Exported chain heads anchor it
  externally.
- **Remediation verification** applies to later target versions only. Model-only findings cannot be verified
  by re-running a model; they need deterministic or runtime evidence.
- **Relay (R-48).** A same-user process with debugging or injection rights over SAFE remains outside the
  defended boundary. M8: conditionally accepted for exactly that case (ADR-0035); every other condition is
  tested and not accepted.
- **Linux.** The scanner sandbox (Seatbelt) is macOS-only. Hosted CI on Linux skips every
  sandbox-dependent test (reported as skipped). The self-test refuses a private home under Linux `/tmp`.
  Linux is not a supported platform.
- **Accessibility.** Audited in M8 (see above).
- **Console.** UI-02 implemented in M8: the architecture preview uses file names only (heuristic) and profile
  suggestions are never applied automatically. The visual design is owner-accepted for v1.0 development;
  aesthetic refinements are deferred.

## M8 limitations (2026-12-03, updated 2026-12-04)

- **Rule coverage:**
  - Two gaps found on the AI corpus v1 held-out set (PyJWT `verify_signature: False`; Node `exec` with an
    interpolated command) are closed by SAFE-authored rules (`scanners/rules/safe-app.yaml`). They were measured on
    the independent held-out v2 set (6/6); corpus v1 results are kept as originally measured.
  - The truncated synthetic private key (`v-pem`) is still not detected.
  - Scanner severities are rule-level: 5/7 exact, 6/7 within one level on corpus v1 held-out. This is below the
    95 % threshold, because Bandit rates `random` LOW where the ground truth says high (`h-token`).
- **Live AI (Stage A, manual).**
  - Round 1 of 2 imported: Fable 5.2, 9 answers and 1 refusal (a provider safety classifier, category "cyber",
    stopped the svc-gamma architecture request; it was recorded and not retried).
  - All answers after the first shared one conversation (not independent), and one ran at a lower effort.
  - Round 2 (threat models and Opus 5.5 challenges) awaits the owner's answers.
  - Subscription sign-in is recorded as not confirmed by the owner.
  - Stage C (API) awaits budget approval; Stage B is deferred.
  - Owner decision 2026-12-04: round 1 counts as preliminary evidence only. It is not independently reproducible.
  - ASVS mapping cannot be measured with prompt v1, which does not ask the model for ASVS ids. Review prompt v2 does
    ask, and is the default for new sessions; there are no v2 measurements yet.
  - Corpus v1's negative control (`svc-delta`) contains real residual weaknesses, so AI false positives on it are
    not a valid measurement. Negative control v2 (`svc-epsilon`) passes the deterministic scanners; its AI run is
    pending.
  - AI consistency and the injection-reporting rate are not measured. The metrics and the labelled set (`svc-zeta`)
    are ready for Stage C.
  - SAFE has no product-level merged severity. The evaluation's "final evidence-supported severity" is derived from
    SAFE's evidence classes (ADR-0040), and the report still lists scanner and AI findings separately.
  - Owner decision 2026-12-04: source-confirmed SAFE checks are confirmed *control observations*, not confirmed
    vulnerabilities (ADR-0041). The static sets therefore have no confirmed vulnerabilities, and the historical 0/2 is
    kept. Confirmed-vulnerability precision on the runtime held-out set is 6/6.
- **Runtime confirmation effectiveness.**
  - History: v1 6/12 (name-dependent provider); v2 autonomous 9/14, declaration-assisted 1/14 (proposal overflow
    defect, since fixed).
  - Held-out v3 (frozen before its run; written by the same author as the implementation, so not independent):
    declaration-assisted **15/18**, autonomous **10/18**.
  - Autonomous mode cannot find routes the application neither links nor documents. It never guesses that a route
    requires authentication: only OpenAPI security requirements or operator declarations make that check apply.
  - SSRF probing needs a URL-valued parameter marked in metadata or an example value.
  - Validations beyond the operator's P5 action bound are blocked, by design. In runtime v4, the
    declaration-sized bounds (one per declared candidate) still blocked 2 validations. The cause was not
    investigated before reporting.
  - Autonomous discovery cannot find operator-only routes (runtime v4: 10/19). Declaration-assisted is the
    acceptance mode (ADR-0043): 17/19.
  - Probes are GET-only: POST-only forms and denial of service are not tested.
  - IDOR candidates assume SAFE's synthetic-data convention (identity i owns record i).
- **AI evaluation: two automated run sets, one model family** (Stage C 2026-12-05, Stage D 2026-12-06).
  - Stage C: 23 requests through the official API on included credits (Fable 5.2 review, Opus 5.5 challenge), on a
    held-out corpus written within the project. Stage D: 20 requests, on corpus v1 `svc-beta` (regression) and the
    independently authored set `asvs-independent-v1` (docs/m8-stage-d-results.md).
  - The independent set was authored and reviewed by isolated agents of one model family (Claude Sonnet 5.5), not
    by independent humans. Its severities were never reviewed.
  - Visible-set recall comes only from the operator-run Stage A (preliminary).
  - **ASVS mapping.** Stage C recollection: 38/44, kept as the baseline. Until ADR-0046, SAFE's own validation marked
    every proposed `V`-prefixed id unknown; the scores were not affected (docs/m8-asvs-root-cause.md, results §2.4).
    The grounded mapping reaches 29/30 on the independent set, but:
    - it maps only to requirements its retrieval offers: when no acceptable requirement is retrieved it may answer
      `not_applicable` instead of `unresolved` (`iota-10`; also `h-logic` in the regression set);
    - it adds secondary ids beside the primary one (id-level precision 86.8 %), at least one of them loose;
    - it does not verify requirements: ASVS requirements stay NOT TESTED in the coverage matrix.
  - **Final severity is approximate (±1 level).**
    - **Before the correction (set B):** 16/34 exact (47.1 %), mostly one level lower than the set's author. Root
      cause: no severity rubric, and noisy single-author references (docs/m8-severity-root-cause.md).
    - **The corrected method (ADR-0047, CVSS v4.0 rubric answered by the challenge and scored by SAFE) met the
      registered criterion on the independent set S** (docs/m8-stage-e-results.md): 22/31 exact (71.0 %), 31/31
      within one. The qualifications:
      - The margin is one item.
      - The set has a single low reference and no informational one, so the low end is effectively unmeasured.
      - On the same findings, the reviewer's unguided proposal also scores 22/30. A gain over the old method is not
        demonstrated; the errors move from under-rating to over-rating.
      - On the owner-reviewed corpus v1 `svc-beta` the rubric over-rates: 10/13 exact and 12/13 within one, against
        Stage D's 12/13 and 13/13. `h-debug` (debug mode) goes from medium to critical.
    - **Expect a tendency to rate one level high** for injection, path traversal and prototype pollution when the
      deployment is not described. The rubric then assumes network reachability and no unseen protections.
    - The rubric sees the finding's description and cited excerpts (±3 lines), not whole files. Where the material is
      silent, the stated deployment assumptions apply.
    - Every final AI severity shows its basis (rubric or proposal) and the CVSS v4.0 vector it came from. The vector is
      never a CVSS score of the finding.
  - **AI finding inventories are not reproducible between runs** (supported-finding Jaccard 0.505 over three
    identical runs). The same weaknesses are found, but extra findings, granularity, CWE labels and lines vary. Do not
    diff AI findings between runs or use them as a baseline. Confirmed findings are unaffected: model output cannot
    create or select them (docs/m8-consistency-disposition.md).
    **Longitudinal comparisons:** comparing two assessments of the same application over time (for example before
    and after a fix) is reliable for confirmed findings and for deterministic scanner findings, but not for AI
    findings: an AI finding missing from a later run is not evidence of a fix, and a new one is not evidence of a
    regression. A fix is verified only by re-test evidence on a changed version. The owner accepted the consistency
    requirement on the confirmation-path invariant (2026-12-06); AI finding normalization is post-v1.0 backlog.
  - Stage B is disabled (ADR-0042).
- **Included-credit safety depends on owner-verified Console settings:** purchased balance 0, auto-reload off, not
  invoiced.
  - SAFE cannot observe them. It requires re-verification after 72 h and reserves each request's upper-bound cost
    locally.
  - SAFE's ledger is an estimate. The Console is authoritative.
- **Structured-output constraints are enforced by SAFE, not by the provider** (ADR-0045).
  - The Messages API cannot enforce numeric bounds, string lengths, patterns or list sizes. The wire schema carries
    them in field descriptions as guidance only.
  - SAFE validates every answer against the canonical schema and discards violations as `invalid_output`. Their
    consumption still counts.
  - The no-inference schema probe (token counting) supports the wire schemas but does not prove them. The
    provider's grammar compilation is only exercised by real requests.
- **Ground truth v2 is retrospective.** It was written after the evaluated answers were seen. Its scores are never
  independent validation, and the frozen v1 scores remain the record.
- **AI adapter:** the API adapter streams (`messages.stream`). Live validation: Stages C, D and E (57 requests). A
  live refusal (category "cyber") and a live truncation at the output limit were both handled as designed in Stage E
  (recorded, charged, not retried, reported as limitations). Mid-stream cancellation and HTTP error paths are
  validated offline only.
- **Console:** shows evidence classes but not yet the new finding categories. Reports and exports show both.
- **Native macOS VM:** provisioned by the owner and validated on 2026-12-04: I3 isolation checked inside the
  guest, preflight, observation, GUI test, reset, crash recovery and cleanup, all on a synthetic app only. Native
  exploit validation is not implemented.

- **Not release-ready (historical, 2026-12-04).** Resolved: the owner accepted M8 on 2026-12-06 with the
  qualifications recorded in docs/m8-closure-matrix.md. The gaps listed at the time were
  (docs/m8-owner-decision-package.md):
  - real-model AI validation: Stage A round 2, and the measurements in AC-M8-01 that remain open;
  - AC-M4-01's real streamed API evidence, which needs the included-credit Stage C run;
  - the owner's review of the evaluation report (AC-M8-05) and the VoiceOver check.
- **Detection evaluation.** It measures deterministic static scanners on a small held-out set only. It is
  not evidence of general detection effectiveness. Logic flaws (e.g. IDOR) are expected misses for static
  tools.
- **Release dry run.** Its provenance is a local, unsigned record. **M9:** the release workflow
  (`.github/workflows/release.yml`) adds signed build-provenance and SBOM attestations (GitHub/Sigstore) for tag
  builds and verifies them before creating a draft release. The wheel is not notarized (it contains no executable
  binaries); scanner binaries are verified against their publishers' checksums.
- **Third-party notices** over-include build-only console packages. The exact set of modules in the bundle
  is not computed.

## v1.0.0 release limitations (M9, 2026-12-06)

The user-facing summary is docs/manual/limitations.md. Added or made explicit during release preparation:

- **Dynamic testing scope.** Replica Dockerfiles may build only `FROM` allowlisted, digest-pinned images; the v1.0.0
  allowlist has one image (nginx-unprivileged 1.30.6-alpine with njs). The adaptive loop uses the deterministic
  synthetic proposal provider only; model-directed dynamic testing is not part of v1.0.0.
- **Native macOS runtime testing** is not available through `safe dynamic` (sessions for `macos_native` environments
  are refused). The I3 VM controls were validated with repository tooling only (`tools/m8_vm.py`).
- **Official API provider setup** is a manual `config.yaml` edit (no guided command). In the included-credit record,
  `manifest_sha256` is required and recorded but requests are not compared against it; the ceiling, the 72-hour
  verification and the 7-day authorization bound consumption. The metered (paid) path was not exercised live.
- **Fresh-machine installation** was validated in a clean, temporary home and environment on the development Mac, not
  in a separate macOS user account (docs/m9-release-readiness.md).


## M11 framework completion (v1.1.0, 2026-12-06)

Each item is in exactly one class: implemented and validated; implemented with offline or synthetic evidence only;
live-model effectiveness unmeasured; accepted limitation; deferred.

- **AI token accounting (implemented, synthetic evidence).** SAFE cannot count provider tokens offline. Every limit and
  reservation uses a conservative bound, `ceil(serialized bytes / 2.4) + 6000`, calibrated once on 57 recorded synthetic
  requests (all covered). It is a bound, not a measurement. Plans are sized on the complete rendered request with an
  output reservation and a safety margin, and every request is bounded and checked again immediately before sending;
  requests outside the approved manifest are refused. Included-credit authorizations written by the retired M8
  tooling (`manifest_binding: evaluation`) are recorded but cannot be compared per request.
- **AI coverage and recovery (implemented, offline evidence).** Files a denied, refused, truncated or skipped unit did
  not review are listed per session (`safe ai coverage`) and in every report. Recovery is an owner replan
  (`safe ai replan`) under a new manifest and a new approval; nothing is retried automatically.
- **AI finding identities (implemented; one registered measurement).** Normalized cross-run matching reached a mean
  Jaccard of 0.895 on three recorded synthetic runs (one target, one model family). It is bookkeeping for comparison:
  a matched AI finding is not more true, and an unmatched one is neither fixed nor new.
- **Deployment context (implemented, deterministic tests; live accuracy unmeasured).** Owner-declared exposure,
  authentication and data sensitivity only ever lower contextual severities, are shown beside the original, and do not
  change gates. Whether they improve severity accuracy with a live model is not measured.
- **Swift/Objective-C static rules (implemented; AC-M11-14 NOT MET, accepted as a documented limitation, owner decision 2026-12-07).** On the independently authored held-out set the
  pack detected 26 of 29 planted conditions (89.7 %, below the 90 % threshold) and produced one finding on a hardened
  file (a TLS rule cannot see that the trust was evaluated before `URLCredential(trust:)`). Misses: a Swift fixed-/tmp
  path form, Objective-C hard-coded secrets (no ObjC secret rule) and one Swift permission form. Objective-C rules are
  regex rules (Semgrep has no Objective-C parser) and are weaker than the Swift rules. No compiler-based analysis
  (SAFE does not build targets).
- **Native macOS runtime (implemented; validated on a purpose-built synthetic app).** Observation only, in a fresh
  clone of the owner-provisioned golden image with isolation verified first: file modes, symlink following, fixed
  temporary paths, listeners, launchd jobs and Mach services, crashes on declared inputs. Not done: exploit
  validation, GUI automation, fuzzing (deferred by owner decision). Needs the owner-provisioned I3 image; one clone at
  a time; not concurrent with Docker-based sessions.
- **Model-directed dynamic proposals (AC-M11-18 not delivered; deferred, owner decision 2026-12-07).** The adaptive loop
  still uses the deterministic synthetic proposal provider. Routing proposals through the AI provider abstraction needs
  a billed, ledgered request path and a manual export/import cycle for dynamic rounds; without authorized live
  inference it could only be exercised with the deterministic stub, which demonstrates nothing beyond the existing
  synthetic provider. Deferred with the live-model campaigns: SAFE 1.1.0 does not let a model propose runtime
  tests.

## Standalone readiness program (1.2.0 candidate, 2026-12-13)

**Owner decision 2026-12-14:** operational readiness of SAFE 1.2.0 at `b122637` accepted within the approved standalone
profile (option A); the R7 v2 shortfalls below (T1, T7) are **accepted as documented limitations** (explicit owner risk
acceptance; tracked in issues #8 and #9). The measured results and the formal NO-GO on the registered criteria are
preserved. Before that decision SAFE was beta; the supported profile and every exclusion are in
[standalone-readiness-program.md](standalone-readiness-program.md). Deferred capabilities (R2, R3, R5 and the list
there) are not implemented and are never reported as passed.

- **ASVS requirement verification (R4) is partial by design.** The method inventory (`safe-asvs-methods` 1.1.0 since the
  improvement cycle; 1.0.0 before) covers
  23 of 345 ASVS 5.0.0 requirements. FAIL means a deterministic scanner finding matched the method; it is unconfirmed
  until triaged, and a false-positive disposition withdraws it. A clean scan gives at most PARTIALLY VERIFIED, only for
  languages with at least two backing rules (Python and JavaScript/TypeScript for most methods); nothing is ever PASS.
  Methods match the scanner's validated CWE (claimed CWEs only when no CWE release is pinned) or listed rules; rules
  that cannot tell a weak hash from a weak cipher can report under both 11.3.2 and 11.4.1. The inventory was reviewed
  independently (two passes, all findings resolved or disclosed); it is SAFE-authored content, not OWASP guidance. A
  15.2.1 FAIL does not assess whether the owner's remediation time frame (V15.1.1) is breached.
- **Dependency databases (R6).** Application dependencies are matched only for PyPI, npm, Go and crates.io, OS
  packages only for Alpine, Debian and Ubuntu. Other ecosystems' lockfiles make the result partial (or NOT TESTED when
  they are the only manifests); a database older than 7 days makes it partial. The database is a dated snapshot.
- **Python-based scanners and interpreter upgrades (R6).** A Homebrew (or other) Python patch upgrade breaks Semgrep and
  Bandit environments; SAFE now reports them as not verified and `safe tools install semgrep bandit` repairs them
  (the old environment is quarantined). Until repaired, SAST is a tool error, never clean.
- **Remediation verification.** Code (SAST) fingerprints include the line, so a weakness that only moved lines used to
  look fixed; since 1.2.0 the same rule in the same file makes verification inconclusive. A code weakness moved to a
  different file can still look fixed. Since the improvement cycle, IaC findings are identified by file, resource and
  rule (Terraform block, Kubernetes object and container, Compose service, Dockerfile stage) and dependency fixes by
  package and advisory: the same advisory on the same package at any version, in any manifest, is `still_present`; the
  same IaC rule on another *existing* resource does not hide a fix, but on a resource that replaced the original (a
  possible rename) the result stays inconclusive. Resource keys are derived textually and can be wrong for unusual
  layouts (then line identity applies). A dependency scan that is partial only because of lockfiles without an offline
  database counts as re-test evidence for the scanned manifests when the database is fresh.
- **Security-category rules only (improvement cycle).** SAFE reports community Semgrep rules of the `security`
  category (and rules without a category); best-practice, correctness, performance, maintainability, compatibility and
  similar results are not reported, and each scanner run counts them in `coverage.not_reported`. Two imprecise community
  rules (Kubernetes root containers ignoring a pod-level `runAsNonRoot`; the JavaScript bracket-access "object
  injection" audit rule) are replaced by SAFE rules and counted there too. Bandit import notices (B401–B415) are folded
  into a call-level Bandit finding of the same CWE in the same file. SAFE's own rule packs (Python, JavaScript/
  TypeScript, Kubernetes, Terraform, Dockerfile) are pattern and intra-procedural taint heuristics: guards such as
  allowlist or containment checks are recognised only in common forms, cross-function data flow is not followed, and a
  missing match never proves absence.
- **Effectiveness evidence (R7): five of eleven registered thresholds NOT MET** on the frozen, independently authored
  held-out set (one run, 2026-12-13; nothing tuned afterwards). Deterministic recall 33/40 (82.5 %, threshold 90 %);
  SAST 14/20 (70 %, threshold 80 %): missed were SQL injection through a TypeScript template literal, `jwt.decode`
  used for authentication, a session cookie with `secure`/`httpOnly` false, salted SHA-1 password hashing and an
  Express `res.download` path traversal (all in the TypeScript service), lxml XXE with `resolve_entities=True`, and a
  Kubernetes pod with `runAsUser: 0`. Precision 0.768 under the strict definition (threshold 0.80). Hardened twins: no
  confirmed High/Critical finding, but 4 and 8 dependency advisories (threshold ≤ 3) against the versions the author
  chose as fixed (published advisories, not false positives). ASVS verification agreement 124/138 (89.9 %, threshold
  90 %). Remediation: no false `fixed_verified`, but only 51/67 truly fixed claims verified (76 %, threshold 90 %),
  because a remaining same-rule finding in the same file makes verification inconclusive (by design) and two IaC rules
  still report the hardened file. Severity, reproducibility, release decisions, evidence integrity, report privacy and
  honest reporting of untested scope met their thresholds. Known-fixture detection is not evidence of general
  detection effectiveness. Details: [standalone-readiness-report.md](standalone-readiness-report.md) §6.
  These v1 results are preserved unchanged. The owner accepted the NO-GO recommendation and authorised one bounded
  improvement cycle (2026-12-13); its independent re-measurement on a new held-out set (R7 v2, pre-registered in
  [r7-v2-effectiveness-validation-plan.md](r7-v2-effectiveness-validation-plan.md), same thresholds) is reported in
  the readiness report.
- **Effectiveness evidence (R7 v2, after the improvement cycle): two of eleven registered thresholds NOT MET** on a
  new, independently authored, reviewed and frozen held-out set (one run on the frozen implementation, 2026-12-14 UTC;
  nothing changed afterwards). Deterministic recall 43/49 (87.8 %, threshold 90 %; every category at or above 80 %):
  missed were a Python refresh-token cookie with `secure=False`, TypeScript SSRF through a feed-import URL and command
  injection through an `ffmpeg` title, a browser DOM open redirect through `returnTo`, a cleartext HTTP upload from a
  JavaScript back end, and a Terraform bucket without a public-access block. Remediation: no false `fixed_verified`,
  but 116/130 truly fixed claims verified (89.2 %, threshold 90 %). Met: hardened twins (0 suspected), strict precision
  0.987 (adjudicated 0.987), severity 40/43, reproducibility, ASVS agreement 130/138, release decisions, integrity,
  privacy, honest untested scope. Details: [standalone-readiness-report.md](standalone-readiness-report.md) §6.2.
- **A clean dependency scan reports no parsed packages.** SAFE runs osv-scanner without `--all-packages`, so manifests
  without a vulnerable package are absent from its report. Consequences (both conservative): remediation of a fixed
  dependency in a repository that also holds an unsupported-ecosystem lockfile ends *inconclusive* (11 of the 14 R7 v2
  T7 shortfalls), and ASVS 15.2.1 is NOT TESTED rather than PARTIALLY VERIFIED on a clean manifest. Found on the
  held-out set and therefore not corrected in this candidate. Tracked in issue #8.
- **`safe.python.path-traversal-file-response`** does not recognise allowlist membership checks as guards (one false
  positive in SAFE's own console code, self-assessment of the candidate). Tracked with the R7 v2 detection gaps in
  issue #9.

