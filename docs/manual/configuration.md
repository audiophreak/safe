# Configuration

SAFE reads one file, `config.yaml`, in its state directory (macOS default
`~/Library/Application Support/SAFE/config.yaml`). `safe init` creates it with safe defaults.

- **Strict validation.** The file must be private (mode 0600, not a symlink). Unknown keys and out-of-range values
  are rejected with an error that names the key.
- **Pinned per assessment.** The configuration in force when an assessment is created is stored with it (its
  SHA-256 is recorded) and used for its whole life, including resumes. Editing the file never changes a running or
  finished assessment.
- **Validated example.** [`examples/config.example.yaml`](https://github.com/audiophreak/safe/blob/main/examples/config.example.yaml)
  shows the common settings.
- **Every key.** The [configuration reference](reference/configuration.md) lists every key with its type, default
  and bounds; it is generated from the code.

## Settings you are most likely to change

| Key | Default | Why you might change it |
|---|---|---|
| `service.port` | `48765` | Another program uses the port. SAFE reports a conflict; it never kills the other program |
| `service.session_idle_hours` | `12` | Console session idle expiry |
| `storage.evidence_dir` | `~/SecurityAssessments` | Keep evidence on another private volume |
| `storage.assessment_quota_bytes` | 10 GiB | Larger repositories. Start requires twice the quota free, and new work pauses below `free_space_reserve_bytes` (5 GiB) |
| `concurrency.max_concurrent_assessments` | `2` | Parallel assessments (Deep is limited to one at a time by `max_deep_assessments`) |
| `governance.owner_identity` | unset | Your name or handle, recorded on governance decisions (risk acceptance, release decisions). Required before you record any |
| `governance.release_policy_file` | unset | A private release policy ([Release gates](release-gates.md)) |
| `runtime.keep_awake` | `false` | Keep the Mac from idle sleep while a dynamic session runs |
| `runtime.docker_executable` | unset | Absolute path of the Docker CLI if it is not found on `PATH` or in the standard Docker Desktop locations |
| `targets.api_registration_roots` | `[]` | Directories under which the console may register targets. Empty disables registration from the browser |
| `ai.*` | live AI disabled | See [AI providers](ai-providers.md). Provider enablement, budgets and billing can be changed only in this file, never from the browser |

## Settings that must not be weakened

Some keys are invariants. SAFE refuses any other value:

- `service.host` accepts only `127.0.0.1` or `::1`. SAFE never listens on other interfaces.
- `ai.allow_model_substitution` and `ai.allow_paid_fallback` must be `false`.
- Additional AI spending (`ai.budget.metered_authorization_usd`, `per_assessment_usd`, `monthly_usd`) defaults to
  USD 0. An amount above 0 requires `authorized_by` and `authorized_at` (see
  [AI providers](ai-providers.md#financial-safeguards)).

## Environment variables

| Variable | Effect |
|---|---|
| `SAFE_STATE_DIR` | State directory (same as `--state-dir`) |
| `SAFE_EVIDENCE_DIR` | Evidence directory (same as `--evidence-dir`) |
| `SAFE_ANTHROPIC_API_KEY` | API key for the official API provider, only when `ai.anthropic_api.api_key_source: env` (the default source is the macOS Keychain) |

## Applying a change

1. Stop the service if it is running: `safe console stop`.
2. Edit `config.yaml` (keep mode 0600).
3. Run `safe doctor`: it validates the file and reports the first problem.
4. Start the service again with `safe console`.

Assessments created before the change keep their pinned configuration.
