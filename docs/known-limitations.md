# Known limitations and open security concerns (M1–M7)

Status as of 2026-12-03. Each item states what is true today; none is hidden behind a capability
claim. Items marked **[future]** are planned for a later milestone.

## Capability limitations

1. **Static analysis only (M3).** `--static` runs sandboxed deterministic scanners (secrets, SCA,
   SAST, SBOM, Git-history secrets (M7), macOS/shell/launchd configuration checks). AI review (M4)
   and dynamic testing (M5) are separate sessions. Release decisions are evaluated on demand
   (`safe gate`, M7); the stored outcome field stays `NOT_ASSESSED`. Detection was measured only on SAFE's synthetic fixtures
   (m3-implementation §3), and no general detection rate is claimed. ASVS and other official
   requirements stay NOT TESTED (no official mapping); only SAFE-authored controls receive check
   results, and partial checks never yield PASS. **[future]**
1a. **Scanner containment** depends on macOS Seatbelt (`sandbox-exec`, deprecated by Apple).
   Residual limits per ADR-0020: file metadata is readable, memory is uncapped, and a process that
   clears its environment and detaches can escape the sweep. On other platforms scanners stay
   disabled.
1b. **Coverage gaps by design (M3):**
   - No Xcode analyzer (it would build the target).
   - The offline vulnerability database is a dated snapshot.
   - **TOOL-04** (Git-history secret scanning) is implemented in M7 (ADR-0032) for repository targets.
     Artifact and image targets report it NOT TESTED. The view is limited to 256 MiB and 200,000 blobs;
     truncation yields `partial`.
   - **TOOL-05** stays a requirement, reassessed in M7, that must be met before the first operational
     image or IaC assessment:
     - the Syft SBOM is **not** matched to vulnerabilities;
     - OSV-Scanner does not scan container images;
     - there are no IaC rules (Terraform, Kubernetes, Dockerfile, compose).

     Planned approach: offline OSV matching of the Syft CycloneDX SBOM (no new tool), then IaC rules.
2. **AI review (M4) has never run against a live model.**
   - Operational providers: the offline **fake** provider (a deterministic pattern stub, labelled
     SIMULATED, not AI analysis) and the **manual** owner-operated workflow.
   - The **Claude Code** and **API** adapters are implemented but disabled. They were tested only
     against a local stub executable and an SDK-shaped fake client, which is not live validation.
     The API adapter also needs the official SDK, which is not a SAFE dependency in M4.
   - Not measured: real-model recall (AC-M4-08), behaviour on real Claude Code output streams
     (AC-M4-01, second half), and structured-output schema compatibility with each provider.
2a. **AI trust boundary residuals.**
   - Redaction is pattern-based, so unknown secret formats can pass. The **scanner-flagged** lines
     are always redacted.
   - Injection markers are heuristic. Subtle injection that misleads a model is not detected; it can
     cause false negatives, but it cannot grant authority.
   - Citations prove only that the quoted text exists at the cited lines, not that the weakness is
     real.
   - The manual workflow cannot verify which model answered.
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
     - native macOS runtime testing and native exploit validation: no I3 VM. An image download
       (~15–18 GiB) and a VM tool need owner authorization (docs/macos-vm-provisioning.md).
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
2d. **SAFE Console (M6).**
   - Settings are read-only; configuration changes go through the CLI or `config.yaml`.
   - The console does not yet provide:
     - model/reasoning selection (real inference is disabled);
     - AI session start;
     - multi-target roles;
     - per-discipline selection;
     - P5 rule display;
     - per-phase retry;
     - exports;
     - release gate (M7).
   - Accessibility follows WCAG 2.2 AA practices (labels, landmarks, focus rings, contrast tokens),
     but no formal audit was performed.
   - Owner visual acceptance (AC-M6-07) is pending.

3. **Assessment-level approvals** (`WAITING_FOR_APPROVAL`, `safe approve/reject`) exist in the
   state machine only; no code path requests one. AI sessions (M4) have their own approvals:
   - disclosure-manifest approval;
   - an owner decision after budget, authorization or model-availability stops.

   Exploit-validation approvals are implemented for dynamic sessions (M5) and in the console (M6).
4. **Snapshots** contain committed content only; Git LFS objects are snapshotted as pointer files;
   submodules are recorded but not fetched; symlinks are recorded but not materialized.
5. **SAFE Console** replaced the M1 temporary monitoring page in M6 (see 2d for its gaps).
6. **CPU/memory watchdogs and macOS memory-pressure pausing** are designed (resource-management §2)
   but not implemented; only disk safeguards are. Sleep prevention (RES-02) is not implemented. **[future]**
7. **JSON Schemas** are generated (M2) for the amendment, manifest and catalog models only; the
   finding/report interchange schemas follow with findings in M7. Fixtures are validated through
   Pydantic (source of truth); no independent JSON Schema validator is installed. **[future: M7]**
8. **JSONL mirror of the event log** in the evidence directory (lifecycle §5) is not implemented;
   the SQLite event log is the single source. **[future: M7]**
9. **No LaunchAgent**, `safe migrate`, `backup/restore`, `data purge`, `uninstall`. Migrations run
   automatically (with backup) when SAFE opens the database. **[future: M6/M9]**

10a. **Targets, testing policies and exploit-validation approvals** (TGT, CAP, POL, APR, AIDYN, NET,
    ENV, ISO): the **schemas and pure decision functions exist (M2)**; nothing operational does. SAFE
    still registers source repositories only, runs no runtime testing, requests no approvals and
    the engine accepts only v1 manifests for assessments (v2 is a validated schema, not yet wired
    into assessment creation). Operations M3–M7, validation M8. **[future]**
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
    content, not official standards. They await the owner's content review (AC-M3-11), and no check
    verifies them until M3 (static/configuration) and M5 (dynamic). **[future]**
10e. **CWE classifications are validated only on request** (`safe standards cwe`). No findings exist
    before M3, so validation on finding creation is gated by AC-M3-10. **[future: M3]**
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
    in M1: hosted CI did not run (no push authorized). The CI workflow is defined for Ubuntu and
    macOS. **[pending: milestone CI run]**

## Process limitations

18. **AC-M1-10 is partially met**: ruff, mypy `--strict` and pytest are green locally; the CI
    workflow is defined but has not run (push not authorized in this assignment).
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
  defended boundary. The residual is not accepted; it awaits the owner's decision.
- **Linux.** The scanner sandbox (Seatbelt) is macOS-only. Hosted CI on Linux skips every
  sandbox-dependent test (reported as skipped). The self-test refuses a private home under Linux `/tmp`.
  Linux is not a supported platform.
- **Accessibility.** No formal WCAG audit of the console yet.
- **Console.** UI-02 (architecture, profile and baseline review in the wizard) is not implemented. The visual
  design is owner-accepted for v1.0 development; aesthetic refinements are deferred.

