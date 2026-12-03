# ADR-0022: Provider-independent AI sessions with an engine-enforced trust boundary

- **Status:** Accepted for M4 (real providers implemented but disabled; live use decided at the M4 gate); **amended in M5**: an upheld challenge yields `model_corroborated` (model agreement is not source evidence); `source_supported` needs deterministic evidence; runtime evidence is reported separately
- **Date:** 2026-12-02
- **Amends:** ADR-0006 (invocation profile), ADR-0016 (provider independence)

## Context

M4 must add AI-assisted review without letting a model, the target or an imported file widen
SAFE's authority, and without any live model probe, paid inference or change to the owner's Claude
account during the milestone (owner instruction, D3/D5). Anthropic's documentation (reviewed
2026-12-02) says the following:

- Third-party developers may not offer Claude.ai login, or route requests through
  Free/Pro/Max/Ultra credentials on behalf of their users.
- Developers may not collect, store or intermediate Claude.ai credentials.
- End users may sign in to the unmodified Claude Code binary themselves.
- API keys are the documented authentication for products and agents.

## Decision

1. **AI sessions are separate from static assessments.**
   - A session attaches to a *completed* static assessment, after the deterministic tools have run.
   - It verifies the assessment's snapshot hash.
   - It records its own work units, ledger, findings and evidence.
   - It never changes the assessment's results or verdict, which stays `NOT_ASSESSED`.
   - Session states, work-unit checkpoints, cancellation, stop/resume and crash reconciliation follow
     the M1 patterns:
     - one transition function;
     - one atomic commit per unit;
     - executor identity recorded and checked.
2. **Four providers behind one contract** (`safe_framework.ai.providers`):
   - **`fake`**: deterministic and offline, labelled *simulated*.
   - **`manual`**: SAFE exports a request bundle; the owner runs it in their own Claude Code session
     and imports a validated result file. SAFE initiates nothing.
   - **`claude_code`**: optional; runs the owner-configured *unmodified* binary, under the owner's own
     login. SAFE never reads credentials.
   - **`anthropic_api`**: optional; the official SDK with a key from an environment variable whose
     name is configured.

   Only `fake` and `manual` are enabled by default.
3. **Claude Code invocation profile.**
   - Flags: `-p --output-format json --model M --effort E --safe-mode --strict-mcp-config --tools ""
     --permission-mode dontAsk --disable-slash-commands --no-session-persistence --system-prompt
     <SAFE prompt> --json-schema <schema>`.
   - Target material is sent on stdin.
   - The working directory is empty and private.
   - The environment is allowlisted: no `ANTHROPIC_*` or other credentials, and telemetry is turned
     off.
   - Process-group termination goes through validated identities.
   - Never passed: `--fallback-model`, permission bypass, `--mcp-config`, `--plugin-dir`, `--add-dir`,
     `--settings`, `--setting-sources`, `--resume`, `--bare`.
   - `--bare` would read only API keys, so it cannot work with subscription login.
4. **API invocation.**
   - `messages.create` with `output_config.effort` and `output_config.format` (JSON Schema).
   - SDK retries are off; SAFE retries a bounded number of times.
   - Never used: the server-side `fallbacks` parameter, or any fallback middleware (no silent
     substitution).
   - The SDK is **not** a SAFE dependency in M4. Adding it needs the owner's approval of a pinned
     version.
5. **Trust boundary, enforced in engine code.**
   - A per-target disclosure policy is checked before a session is created. Modes: disabled
     (default), public code, authorized private code (who/when), redacted evidence only. The policy
     also sets a retention requirement, prohibited categories and path excludes.
   - Providers other than `fake` require the target's registration flag `--ai-allowed`.
   - The context builder works deterministically:
     - It excludes agent instructions, configuration and hooks (`CLAUDE.md`, `.claude/`, `.mcp.json`,
       `AGENTS.md`, editor rule files, hook directories), and credential/key files.
     - It also excludes binary, oversized and policy-excluded files.
     - It redacts secret formats, high-entropy tokens, every line a secret scanner flagged, and home
       paths; personal data too when that category is prohibited.
     - It neutralizes data delimiters, chunks by line ranges and hashes every chunk.
   - **Disclosure approval** is bound to the SHA-256 of the manifest (exact chunks, exclusions,
     routes and estimate). Before anything is sent or exported, the manifest is rebuilt and compared
     with the approved hash. Any change to the snapshot, policy, routes or context limits makes the
     session refuse to send. Fake-only sessions are approved automatically, because nothing leaves
     the machine.
   - Trusted instructions are versioned prompts (hash recorded per request). Target material only
     travels inside `<untrusted_data>` blocks.
6. **Model output is data.**
   - Strict schemas reject unknown keys; there is no field for verification, approval, policy,
     budget or tools.
   - Tool, network or permission requests are recorded as denied proposals and raise security events.
   - Runtime-test ideas are recorded and never executed.
   - Effective model ≠ requested model → the response is discarded and the session waits
     (`model_unverified`).
   - A refusal is respected: the unit is recorded as REFUSED and coverage as incomplete. No retry on
     another model.
7. **Finding status is decided by engine rules.**
   - Every citation (chunk, path, lines, quote) is checked against the transmitted chunk.
   - Statuses: `ai_suspected` → `source_supported` (deterministic corroboration, or an independent
     challenge that upheld it) or `challenge_rejected`. Invalid citations give
     `rejected_invalid_evidence`.
   - The database refuses a "verified vulnerability" status and any CVSS value for AI findings.

## Consequences

- SAFE never runs inference against a live service in M4.
  - The `claude_code` and `anthropic_api` adapters are verified only against a local stub executable
    and an SDK-shaped fake client (synthetic protocol fixtures).
  - This proves SAFE's handling of the documented formats, not the live services.
  - Recorded *real* stream fixtures (AC-M4-01, second half) and the recall threshold (AC-M4-08)
    require authorized live runs.
- **SAFE does not claim Anthropic approved this integration.** It is designed to stay inside the
  documented end-user path. Whether the owner may use `claude_code` with a subscription is the
  owner's decision at the M4 gate (D5), and so is a recorded authorization in configuration.
- Claude Code's own data handling still applies to `claude_code` and to the manual workflow:
  - local transcripts under the user's Claude directory (SAFE passes `--no-session-persistence`
    and `CLAUDE_CODE_SKIP_PROMPT_HISTORY`);
  - consumer or commercial retention terms.

  SAFE never promises zero data retention: only `fake` qualifies for targets that require it.
- The manual workflow cannot verify which model answered. Imported results are labelled
  operator-declared, and a declared model that differs from the request is refused.
