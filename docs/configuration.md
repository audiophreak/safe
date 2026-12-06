# Configuration reference (M1)

> **Current reference (v1.0.0):** every key with its type, default and bounds is generated from the code in
> [manual/reference/configuration.md](manual/reference/configuration.md); guidance is in the manual's
> [Configuration](manual/configuration.md) and [AI providers](manual/ai-providers.md) chapters. This page is the M1-era
> reference; where they differ, the generated reference is authoritative.

File: `<state dir>/config.yaml` (created by `safe init`, mode 0600; symlinks and group/world-readable
files are refused). Unknown keys are rejected. The configuration in force when an assessment is
created is stored with the assessment (hash in `assessments.config_sha256`) and used for its whole
life, including resumes.

| Key | Default | Notes |
|---|---|---|
| `schema_version` | 1 | |
| `service.host` | `127.0.0.1` | **Only `127.0.0.1` or `::1`.** Host names (even `localhost`) and other addresses are refused (HOST-01) |
| `service.port` | 48765 | 1024–65535; conflicts are reported, never resolved by killing |
| `service.session_idle_hours` | 12 | Sliding idle expiry of console sessions |
| `service.launch_token_ttl_seconds` | 120 | One-time launch token lifetime (10–600) |
| `service.max_request_bytes` | 65536 | Request body limit (413) |
| `service.mutations_per_minute` | 120 | Per-principal rate limit on state-changing requests (429) |
| `service.reconcile_interval_seconds` | 15 | Runner liveness reconciliation |
| `service.sse_poll_seconds` / `sse_keepalive_seconds` | 0.5 / 15 | Event stream timing |
| `storage.evidence_dir` | `~/SecurityAssessments` | Overridden by `--evidence-dir` / `SAFE_EVIDENCE_DIR` |
| `storage.assessment_quota_bytes` | 10 GiB | Per-assessment storage quota (snapshot + evidence) |
| `storage.preflight_free_multiplier` | 2.0 | Start requires free ≥ quota × multiplier (NFR-05) |
| `storage.free_space_reserve_bytes` | 5 GiB | New work pauses (`WAITING_FOR_DEPENDENCY`) below this |
| `storage.max_worker_output_bytes` | 1 MiB | Kept per worker; the rest is counted and discarded |
| `storage.max_file_bytes` | 50 MiB | Larger target files are skipped (recorded) in snapshots |
| `concurrency.max_concurrent_assessments` | 2 | Active assessments |
| `concurrency.max_deep_assessments` | 1 | One Deep assessment at a time (LC-11) |
| `concurrency.workers_per_runner` | 2 | Bounded parallel work units per phase |
| `supervision.heartbeat_interval_seconds` | 2 | Runner heartbeat |
| `supervision.stale_heartbeat_seconds` | 60 | Suspected stall threshold |
| `supervision.stall_progress_seconds` | 300 | "No recent progress" threshold |
| `supervision.grace_seconds` | 30 | Graceful stop window (1–300) |
| `supervision.term_grace_seconds` | 10 | SIGTERM → SIGKILL window |
| `supervision.work_unit_timeout_seconds` | 1800 | Per work unit |
| `supervision.max_attempts` | 2 | Retries for transient failures/timeouts |
| `simulation.*` | 2 units, 0.2 s, 1 child | **Engine validation only.** `faults` injects failures for tests |
| `ai.enabled_providers` | `[fake, manual]` | Offline fake (simulated) and owner-operated manual workflow; `claude_code` and `anthropic_api` must be added explicitly **and** authorized (M4) |
| `ai.routes.<role>` | standard_review `manual:claude-opus-5-5:high`; deep_review `manual:claude-fable-5-2:high`; complex_reasoning `manual:claude-fable-5-2:xhigh`; challenge `manual:claude-opus-5-5:high` | Provider, model and effort per role (owner preferences, D3) |
| `ai.budget.*` | metered authorization, per-assessment and monthly USD **0**; 60 requests/session; 120 000 input / 16 000 output tokens per request; 2 retries; 600 s timeout | SAFE-side estimates only; amounts above 0 need `authorized_by`/`authorized_at` ([ai-billing-policy.md](ai-billing-policy.md)) |
| `ai.context.*` | 12 000-token chunks; 512 KiB per file; 8 MiB total; 10 findings per challenge | Context minimization ([ai-data-disclosure-policy.md](ai-data-disclosure-policy.md)) |
| `ai.claude_code.executable` | unset | Absolute path of the owner's unmodified `claude` binary; never discovered implicitly |
| `ai.anthropic_api.api_key_source` / `keychain_service` / `keychain_account` / `api_key_env` | `keychain` / `SAFE Anthropic API` / `safe` / `SAFE_ANTHROPIC_API_KEY` | Where the API key is read at request time: the login Keychain item (default) or the named environment variable; the key itself is never stored by SAFE |
| `ai.allow_model_substitution` / `ai.allow_paid_fallback` | false | Invariants; any other value is rejected |
| `ai.billing.<provider>` | — | `billing_kind` (none/subscription/usage_credits/api_metered/unknown), `paid_usage_authorized`, `spend_limit_usd` (required with paid usage), `usage_limit_turns`, `limit_enforcement` (none/safe_ledger_estimate/provider_enforced), `authorized_by`, `authorized_at`, `inference_authorized` (M4: SAFE may initiate inference with this provider; requires who/when) |
| `runtime.keep_awake` | `false` | Hold an idle-sleep assertion (`caffeinate -i -w <pid>`) while a dynamic session runs; ends with the process; changes no system setting |
| `runtime.docker_executable` | unset | Absolute path of the Docker CLI; default: found on `PATH` or the standard Docker Desktop locations |
| `targets.api_registration_roots` | `[]` | Directories under which the API may register targets; empty = API registration disabled |

Validated example: [`examples/config.example.yaml`](../examples/config.example.yaml).
