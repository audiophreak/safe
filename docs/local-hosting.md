# Local hosting

Status: M1 implemented the service, gateway, sessions and SSE (see [local-api.md](local-api.md));
console UI, LaunchAgent and upgrade/uninstall commands remain M6/M9.

## 1. Network binding

- Bind `127.0.0.1` by default (optionally also `[::1]`). Configuration refuses any non-loopback
  address in v1 (validated at load; startup aborts with an explanation).
- Default port **48765** (below the macOS ephemeral range 49152–65535; not in use on the
  development Mac at M0 inspection). Configurable via `~/Library/Application Support/SAFE/config.yaml`
  or `--port`; conflicts are detected (`EADDRINUSE`) and reported with the owning process name
  when visible — SAFE never kills it.
- Stable URL: `http://127.0.0.1:48765/`. HTTP over loopback (no TLS) is acceptable for loopback
  traffic; cookies are `Secure`-less but `HttpOnly; SameSite=Strict`. TLS on loopback is not used
  because a locally trusted CA would be a larger risk than it removes.

## 2. Security gateway (every request, including SSE)

| Check | Rule | Failure |
|---|---|---|
| Host header | ∈ {`127.0.0.1:<port>`, `localhost:<port>`, `[::1]:<port>`} | 421 Misdirected Request |
| Origin (mutations, SSE) | Must equal one of the allowed origins above; requests without Origin allowed only for safe methods from non-browser clients carrying the CLI token | 403 |
| `Sec-Fetch-Site` | If present must be `same-origin` or `none` | 403 |
| Session | Valid session cookie (or CLI bearer token from the 0600 token file for CLI calls) | 401 |
| CSRF | Mutations need `X-SAFE-CSRF` equal to the session's CSRF token (double submit, constant-time compare) | 403 |
| CORS | No CORS headers emitted; preflights rejected | 403 |
| Headers out | CSP (see console doc), `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store` for API | — |
| Rate limit | Per-session token bucket on mutations | 429 |
| WebSockets | Not used; any upgrade request rejected | 400 |

## 3. Session establishment

1. (M1, ADR-0014) `safe open` mints a random 256-bit **launch token** directly in the state
   database (SHA-256 hash, 120 s, single use); no token file exists. `safe serve` records its PID
   and start time in `run/service.json`.
2. `safe open` opens `http://127.0.0.1:48765/auth/launch#t=<token>`. The
   fragment is not sent to the server; the page POSTs it once to `/auth/launch` (same-origin).
3. Server validates (single use, 120 s lifetime), sets the session cookie, rotates the launch token.
4. Sessions expire after 12 h idle (configurable); `safe open` can always mint a new one.
5. CLI calls use a separate long-lived **CLI token** file (0600) as a bearer header; it is never
   exposed to the browser.

## 4. Lifecycle procedures

| Action | Command | Notes |
|---|---|---|
| **Console (one command)** | `safe console` / `safe console stop` | (M6) Initialize if needed, start detached, open a one-time sign-in link; stop. No auto-start at login |
| Start (foreground) | `safe serve` | Logs to stdout and `logs/service.log` |
| Start (background) | `safe serve --detach` | Writes `run/service.json` (pid, start time, port) |
| Open console | `safe open` | Starts the service first if `--start` given |
| Status | `safe status --service` | Health endpoint + identity check |
| Shutdown | `safe shutdown` | Graceful: stops accepting requests; **does not stop runners** unless `--stop-assessments` |
| Restart | `safe shutdown && safe serve --detach` | Running assessments unaffected |
| Upgrade | `uv tool upgrade safe` (or reinstall from release) → `safe migrate` → restart | DB migrations transactional with backup first |
| Uninstall | `safe uninstall` (removes LaunchAgent if installed, then prints exact data paths); `uv tool uninstall safe` | Data deletion is a separate, confirmed command: `safe data purge --confirm` (moves to Trash) |

## 5. Optional LaunchAgent

- `safe service install-agent` writes `~/Library/LaunchAgents/io.github.audiophreak.safe.plist`
  (label final, ADR-0001) with `RunAtLoad=false` by default, `KeepAlive` on crash
  only, `ProcessType=Background`, absolute path to the installed `safe` executable, logs in the
  SAFE log directory. Loaded with `launchctl bootstrap gui/<uid>`; removed with `bootout`.
- "Start at login" is a separate explicit setting that flips `RunAtLoad`.
- No sudo, no LaunchDaemons.

## 6. Installation layout

| Path | Content | Mode |
|---|---|---|
| `~/Library/Application Support/SAFE/` | `config.yaml`, `state.db`, `run/`, `logs/`, `standards/`, `cache/` | 0700 dirs, 0600 files |
| `~/SecurityAssessments/` | `<assessment-id>/{snapshot,ai-view,runtime,evidence,reports}` | 0700 / 0600 (snapshot read-only) |
| Executable | `uv tool install` location (e.g. `~/.local/bin/safe`) | — |

Linux: `$XDG_STATE_HOME/safe` (default `~/.local/state/safe`) and `~/SecurityAssessments`.
