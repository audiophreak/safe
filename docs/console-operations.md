# SAFE Console — installation, startup, access, shutdown and troubleshooting

The SAFE Console is a static web interface served by SAFE's own local service on `127.0.0.1`. There
is no separate web server, no Node.js process at runtime and no auto-start at login.

## Installation

```bash
uv sync --locked                     # SAFE and its pinned dependencies (the console export ships with the package)
safe init                            # optional: `safe console` initializes on first use
```

Optional components, each owner-authorized and version-pinned:

| Component | Command | Purpose |
|---|---|---|
| Static scanners | `safe tools install --all` | Real static analysis (M3) |
| Runtime tool images | `safe runtime tools install all` | Browser and OWASP ZAP inside isolated replicas (M6); needs Docker Desktop |
| Browser adapter driver | `uv sync --locked --extra browser` (already in the dev environment) | Playwright, which drives SAFE's containerized Chromium |

Rebuilding the console from source (contributors only; needs Node.js 26 and npm):

```bash
python3 tools/build_console.py          # npm ci if needed → next build → verify → install into the package
python3 tools/build_console.py --check  # verify the installed export equals a fresh build
```

## Startup and access

```bash
safe console
```

This command:

- initializes SAFE if needed;
- starts the service in the background on the configured loopback port (default `48765`);
- opens the default browser with a one-time sign-in link.

The token travels in the URL fragment: it is never sent to the server in the URL, never logged and
never placed in a Referer. It is valid once, for two minutes.

| Option | Effect |
|---|---|
| `--port N` | Use another loopback port (when the service is not yet running) |
| `--print-url` | Print the one-time link instead of opening a browser (copy it into a browser on this Mac) |

To sign in again (expired session, another browser), run `safe console` again; a running service is
reused. Sessions expire after `service.session_idle_hours` without activity.

## Shutdown

```bash
safe console stop                     # stops the service; running assessments continue in their own processes
safe console stop --stop-assessments  # also requests a graceful stop of active assessments
```

The Settings page can also stop the service (type `SHUTDOWN`). Runtime environments of running
dynamic sessions are cleaned up by their executors. `safe runtime recover` removes any environment
left by an interrupted session.

## Pages added in M7

- **Reports & release:**
  - the release decision with every reason, policy id and hash;
  - findings by evidence class and coverage with denominators;
  - downloads (private or shareable; attachments with a sandbox CSP);
  - *Save export with manifest*, *Verify integrity*;
  - decision recording with the typed confirmation `RECORD <decision>`.
- **Risk & remediation:**
  - acceptances with their effective state (active, expired, revoked; review overdue);
  - accepting a risk (all fields, typed `ACCEPT`), review and revocation;
  - finding dispositions;
  - remediation verification against a later re-assessment.
- **New assessment:** per-discipline selection and additional targets with roles (an assessment group).
- **Settings:** model, provider and reasoning effort per role, concurrency, keep-awake and owner identity,
  all validated by the backend. Provider enablement, budgets, billing, network, registration roots and the
  release policy file are never editable from the browser.
- **Dynamic session:** scope panel with the selected, ceiling and effective policy, the P5 rules, the
  production restriction and the manifest expiry.

Governance writes through the API require the owner's console session (CSRF). The CLI bearer token cannot
make them.

## What the console never does

- It keeps no tokens, credentials or evidence in browser storage, and does not persist the theme.
- It offers no free-form filesystem, shell or network operation. Targets come only from the configured
  registration roots (`targets.api_registration_roots`), and the service checks every path.
- It does not decide anything. Every action goes through the same engine checks as the CLI, and the
  backend re-checks approvals, policy, scope and state.
- It starts no real AI inference. Model routes are displayed, and AI sessions stay on the CLI.

## Troubleshooting

| Symptom | Cause and remedy |
|---|---|
| "Sign-in required" | No session in this browser. Run `safe console` (or `safe console --print-url`) |
| "Sign-in failed (token expired or already used)" | Launch links are single-use and short-lived. Run `safe console` again |
| `port_in_use` / exit 6 | Another program uses the port. Use `safe console --port 48766` or set `service.port` |
| `console_not_built` (503) | The package lacks the export (source checkout without a build). Run `python3 tools/build_console.py` |
| 421 "unrecognised Host header" | Open the console as `http://127.0.0.1:<port>/` or `http://localhost:<port>/`, not via another host name |
| Event stream shows "reconnecting" | The browser reconnects automatically and replays missed events from the durable log. The assessment is unaffected |
| Browser/ZAP operations "capability unavailable" | Tool images not installed or not verified (`safe runtime tools status`), Playwright missing, or the session is not an isolated replica |
| Dynamic session BLOCKED at provisioning | Docker not running, pinned base image missing (SAFE never pulls) or isolation verification failed; the reason and isolation report are on Targets & isolation |
| Service log | `logs/service.log` in SAFE's state directory; dynamic executors log to `logs/dynamic-<session>.log` |
