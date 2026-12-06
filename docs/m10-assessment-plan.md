# M10 — Claude Status operational assessment: plan and preparation

Status: **suspended indefinitely by the owner on 2026-12-06** (see [framework-completion-plan.md](framework-completion-plan.md)).
The owner-authorized AI phase ran before the suspension; its results are preserved privately, not adjudicated and not
reported, and the unused remainder of the included-credit authorization was revoked locally. The rest of this document
records the plan as prepared. Findings, evidence and host-specific
facts stay in the private M10 workspace (`~/SecurityAssessments/m10-claude-status/`) and are never committed.
Governing rules: [security-and-rules-of-engagement.md](security-and-rules-of-engagement.md) §4,
[macos-assessment-profile.md](macos-assessment-profile.md) §2–3, and AC-M10-01…04.

## Assessment tool: the published SAFE 1.0.0

- The release files were downloaded from GitHub Releases. `SHA256SUMS` verifies, and the build-provenance attestation
  (`release.yml@refs/tags/v1.0.0`) verifies too.
- The wheel (`b62ae6b8…69d2`) is installed with `uv tool install` into an isolated tool directory inside the M10
  workspace, with the `api` extra (official Anthropic SDK 2.9.0) and Python 3.14.
- It runs with a private SAFE home (`SAFE_STATE_DIR`, `SAFE_EVIDENCE_DIR`) in that workspace. It never uses the
  development checkout, the owner's SAFE home or the owner's console.
- In the M10 home: the scanners and data sets were installed by `safe tools install`. Six catalogs were imported and
  verified: OWASP ASVS 5.0.0, MITRE CWE 5.0, FIRST CVSS v4.0 tables, MASVS 2.1.0, and the SAFE native macOS and
  shell/launchd baselines.

## Target snapshot

| Item | Value |
|---|---|
| Release | Claude Status **v1.2.0**, the latest published release. `main` was identical to `v1.2.0` on 2026-12-06 |
| Source | Annotated tag `v1.2.0` (tag object `8618532e…`; unsigned) on commit `4320d6901a10d3a5f418647b10c3f8bc282065f6`. Freshly cloned from the public GitHub repository into the M10 workspace; the owner's live checkout is not used |
| SAFE target | `git_revision` at `v1.2.0`. SAFE snapshot `c86a0a69…` (identical for both workspace clones) |
| Release artifact | `ClaudeStatus-1.2.0-macos-arm64.zip`. `SHA256SUMS.txt` verifies, and the GitHub build-provenance attestation verifies (SLSA v1, `release.yml@refs/tags/v1.2.0`, source digest `4320d690…`). Extracted with `ditto` and registered as an `artifact` target |
| Correspondence | The owner's installed app bundle is byte-identical (tree hash) to the attested v1.2.0 release app. The assessment therefore covers the installed build |

## Coverage: intended (profile §2) versus SAFE 1.0.0

| Discipline / control area | SAFE 1.0.0 | How |
|---|---|---|
| Secrets (tree and Git history) | **Supported** | gitleaks, gitleaks-history |
| Dependencies / SBOM | **Supported, little to analyse** | Syft SBOM. OSV-Scanner reports no supported manifest: the Swift package has no third-party dependencies |
| Shell installers and scripts | **Supported** | ShellCheck; SAFE strict-mode checks |
| Python helper scripts | **Supported** | Bandit, Semgrep |
| Swift source (SAST) | **Partial** | Only SAFE-authored rules: the pinned Semgrep registry rule set contains no Swift rules. Source-level analysis of the 54 Swift files therefore relies on the AI review (findings are hypotheses) |
| GitHub Actions / configuration | **Supported** | Semgrep IaC rules; SAFE checks |
| launchd job definition | **Partial** | SAFE launchd checks cover plist files in the repository. A plist generated at runtime by Swift code is reviewed by the AI phase only |
| Code signing, Hardened Runtime, entitlements, App Sandbox, stapled notarization | **Supported (offline)** | Artifact target: `codesign` verification and inspection of the signed release app. No online Gatekeeper/notarization query |
| Release integrity and provenance | **Verified during preparation** | `gh attestation verify` of the release zip (recorded as preparation evidence, not as a SAFE scanner result) |
| Trust boundaries, process lifecycle and ownership, IPC, file permissions, temp files, symlinks, races and TOCTOU, atomic writes, untrusted hook JSON, command execution, settings-file editing, logging and telemetry, failure handling | **AI-assisted only** | Architecture, threat model, white-box review (Fable 5.2) and an independent challenge (Opus 5.5). Results are suspected findings, never confirmed vulnerabilities |
| **Native macOS runtime testing**: hook execution with synthetic JSON in a sandboxed HOME, Power Guard in the foreground, proc/fs/IPC observation, link-swap probes, concurrency harness, parser fuzzing, soak, fault injection, menu-bar UI checks, power-assertion observation | **NOT TESTED: not supported by SAFE 1.0.0** | `safe dynamic` refuses `macos_native` environments, and SAFE does not build targets. Recorded as coverage limitations; deferred to M11 |
| Build from source, compiler diagnostics | **NOT TESTED** | Not a SAFE 1.0.0 capability |

**Consequence:** no finding can reach runtime confirmation. Deterministic matches are source-confirmed or scanner
observations; AI findings stay suspected. The release-gate recommendation will reflect this: an unqualified GO is
not reachable without runtime evidence.

## Isolation and non-interference

| Rule (RoE §4) | Control |
|---|---|
| Snapshot of a tagged commit; never modify the live repository | Workspace clones from GitHub at `v1.2.0`, and SAFE snapshots those. The live checkout is only fingerprinted: Git `--no-optional-locks` reads of HEAD, refs, index and status |
| Never touch the installed app, hooks, Power Guard, LaunchAgent or Claude settings | Nothing is executed, loaded, signalled or edited. A fingerprint (tree hashes of the app bundle and helper binaries, plist hash, `launchctl print` state, `~/.claude/settings.json` hash only, process PID and start time) is compared before and after (AC-M10-01/02) |
| No runtime of the target | None in SAFE 1.0.0 (above); the release app is inspected with `codesign` only |
| Owner's Claude sessions | The official API provider is used, never the `claude` binary or the owner's sessions |
| External calls | Scanners run in the Seatbelt sandbox without network. The only external calls are the authorized Anthropic API requests of the approved manifest |
| Findings handling | Private M10 workspace only; no publication |

Baseline fingerprint taken before any M10 activity. Re-checked before the AI phase: unchanged.

## AI disclosure and included-credit consumption

- **Disclosure.** Under a `public_code` policy, SAFE would send 117 text files, about 352k estimated tokens, with
  `personal_data` prohibited and credentials always excluded. This is the public `v1.2.0` code. `CLAUDE.md` and six
  images are excluded, and nothing is truncated.
- **How it was computed.** Offline, with the released code's context and plan builders. No policy was recorded and
  nothing was sent.
- **Routes.** Fable 5.2 runs architecture and threat model (xhigh) and 4 review units (high). Opus 5.5 runs the
  challenge (high; up to 10 findings per unit).
- **Settings.** `max_retries: 0` and 32,000 output tokens per request, as in M8.
- **Retention.** Fable 5.2 requires 30-day provider retention.

| Estimate (SAFE list prices; the Console is authoritative) | USD |
|---|---|
| SAFE upper bound before the challenge (6 units, maximum output on every request) | 11.06 (+0.26 for the threat model's derived input) |
| Challenge upper bound (expected 2–4 units; at most about 0.80 each) | 1.60–3.20, at most 4.80 for 60 findings |
| **Expected consumption** (inputs about 15 % below SAFE's conservative estimate, typical output lengths) | **about 7–9** |
| **Worst case / proposed ceiling** | **16.00** (SAFE refuses any request whose upper bound would exceed what remains) |
| Additional out-of-pocket expenditure | **0** (included credits only; purchased balance 0, auto-reload off, no invoicing) |

The included-credit record of M8 is not reused. The M10 workspace has its own record, created by the owner's
authorization, bound to the M10 manifest hash, valid for 7 days, with re-verification after 72 hours. By SAFE's M8
estimates (the Console is authoritative), about USD 70 of the USD 100 included credits remained, but only about USD 15.5 of the USD 45 monthly
workspace spend limit. The owner either raises that limit within the included credits or sets a lower ceiling; the
authorization script checks this.

## Owner authorization and execution

The owner runs `bash ~/Claude/safe-m10-run.sh` (runlog `safe-m10-run`). It:

1. checks the preconditions and non-interference against the baseline;
2. asks for the disclosure decision (`DISCLOSE claude-status v1.2.0`). It then registers an AI-permitted target on an
   identical clone (same snapshot hash), records the `public_code` policy, re-runs the static scan (about 20 s) and
   builds the exact manifest. Nothing is sent;
3. asks for the Console billing facts, then the authorization (`AUTHORIZE M10 <hash12> USD <ceiling>`);
4. records the included-credit authorization in the M10 home only, approves that manifest and runs the AI phases in
   the foreground;
5. prints counts, the ledger, the integrity check and the after-run non-interference result.

After the run, Claude triages the results and assembles the private M10 report: coverage, limitations, gate
recommendation, ledger, requested and effective models, and non-interference evidence. That report is for the owner's
acceptance (AC-M10-04).

## SAFE 1.0.0 defects observed during preparation (deferred to M11; no change in M10)

1. **Installation manual.** If an older Python (3.12) is installed, `uv tool install` fails instead of downloading a
   managed Python. The manual says uv downloads one only "if no Python 3.13 or newer is installed"; it should
   instruct `--python 3.14`.
2. **`safe ai providers` labelling.** It reports `anthropic_api` as `ready` with billing class `api_metered` when no
   billing record exists. Every request is still refused (`authorize_request`: "not authorized … fail closed"), but
   the status contradicts the documented fail-closed default.
3. **`safe tools list --json` display.** For the M10 state directory, `tools_dir` is shown as a wrong path (a
   redaction pattern rewrites part of it as `Users/<user>`). Display only; the tools themselves are found and
   verified.
4. **AI permission.** `ai_allowed` can only be set at registration; there is no command to change it. The workaround
   is a second target.
5. **Swift SAST.** No Swift rules in the pinned Semgrep rule set (coverage gap above).
