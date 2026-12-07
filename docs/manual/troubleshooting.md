# Troubleshooting

Start with `safe doctor` (read-only) and `safe status`. Every command accepts `--json` for exact error codes, and
the logs are in the state directory under `logs/` (`service.log`, `dynamic-<session>.log`). `safe logs asm_…` prints
an assessment's redacted event log.

## Installation and environment

| Symptom | Cause and remedy |
|---|---|
| `safe: command not found` after `uv tool install` | `~/.local/bin` is not on your `PATH`. Run `uv tool update-shell` and open a new terminal |
| `safe doctor` exits 5 | A mandatory check failed (Python older than 3.13, SQLite without WAL, Git missing, a private directory owned by another user or a symlink). The failing check names the problem |
| A directory is reported as too open | SAFE tightens it to 0700 on use; or run `chmod 700` on it yourself |
| Another `safe` precedes this installation on `PATH` | An older checkout or install shadows it. Remove it or call the right one explicitly |
| `safe tools install` fails with a hash mismatch | The download differs from the pinned hash. Nothing is installed; retry later. Do not bypass it |
| A tool is reported unavailable after a Python upgrade | Its environment was built on the old interpreter. Run `safe tools install <tool>` again |
| `safe standards import` is refused | The artifact's SHA-256 differs from the descriptor (a wrong file or a changed upstream file). Use the exact official artifact |

## Assessments

| Symptom | Cause and remedy |
|---|---|
| `COMPLETED_WITH_LIMITATIONS` | Some part could not run. `safe status asm_…` lists each limitation: often a missing scanner (`safe tools list`) or an unselected discipline |
| `WAITING_FOR_DEPENDENCY` | Free disk space is below the reserve, a lock is busy, or a provider limit was reached. Free space or wait; work resumes automatically |
| `INTERRUPTED` | The runner disappeared (crash, sleep, reboot). Run `safe resume asm_…` |
| Start refused for insufficient storage | Free at least quota × 2 (default 20 GiB) or lower `storage.assessment_quota_bytes` |
| Start refused: Deep lock or capacity | Another Deep or too many assessments are running (`concurrency.*`). Wait, or stop one |
| Resume refused: changed snapshot | The repository changed. Use `safe resume asm_… --revalidate` to quarantine the old snapshot and re-run, or start a new assessment |
| A stop stays `STOPPING` with unverified cleanup | SAFE could not prove its processes ended. Check `safe status asm_…` and stop again; SAFE never signals processes it cannot identify |

## Console

| Symptom | Cause and remedy |
|---|---|
| "Sign-in required" or the token expired or was already used | Launch links are single use and valid for two minutes. Run `safe console` (or `safe open`) again |
| Port in use (exit 6) | `safe console --port 48766`, or set `service.port` |
| HTTP 421 "unrecognised Host header" | Open `http://127.0.0.1:<port>/` or `http://localhost:<port>/`, not another host name |
| `console_not_built` (503) | A source checkout without the console build. Run `python3 tools/build_console.py` |
| The event stream shows "reconnecting" | It reconnects and replays missed events by itself; the assessment is unaffected |

## AI sessions

| Symptom | Cause and remedy |
|---|---|
| "provider … is not enabled" or "not authorized" | Live providers are off by default. See [AI providers](ai-providers.md) |
| "billing verification is older than 72 hours" or "authorization has lapsed" | Re-verify the Console billing facts and update the included-credit record |
| "exceeds the remaining … ceiling" | The request's upper-bound estimate does not fit. Nothing was sent; raise nothing silently, decide explicitly |
| A unit is `REFUSED` | The provider refused the request. SAFE records it and does not reword it. The session ends with a limitation |
| A unit is `INVALID` (truncated at the output limit) | The response was cut off. It is charged and not used; decide whether to resume with `--retry-failed` |
| `safe ai import` refused | The declared model differs from the requested one, the bundle or session does not match, a duplicate, or a schema failure. The message says which |

## Dynamic testing

| Symptom | Cause and remedy |
|---|---|
| Session `BLOCKED` at provisioning | Docker is not running, the pinned base image is missing (SAFE never pulls), or isolation verification failed. The isolation report says which |
| "base image … is not an allowlisted, digest-pinned runtime image" | The replica's Dockerfile builds from an image outside the 1.1.0 allowlist ([Dynamic testing](dynamic-testing.md)) |
| "native macOS runtime sessions use `safe dynamic native-start`" | Native apps are observed through `safe dynamic native-start`, not `safe dynamic start` ([Native macOS testing](macos-testing.md)) |
| Browser or ZAP "capability unavailable" | Tool images missing (`safe runtime tools status`), Playwright not installed (`browser` extra), or the session is not an isolated replica |
| Leftover containers after a crash | `safe runtime recover` |
