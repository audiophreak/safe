# Local API (M1)

Status: **implemented and tested in M1** (control-plane foundation). The full console that uses it
is M6. Base URL: `http://127.0.0.1:48765` (configurable port; loopback only).

## Starting, opening and stopping

```bash
uv run safe init                     # once
uv run safe serve --detach           # background service on 127.0.0.1:48765
uv run safe status --service         # is it running? (identity-validated)
uv run safe open                     # browser session via a one-time launch token
uv run safe shutdown                 # stop the service; assessments keep running
```

Foreground: `uv run safe serve` (Ctrl-C stops the service only). Restart:
`uv run safe shutdown && uv run safe serve --detach`. The service records `run/service.json`
(PID, start time, port) and holds an instance lock (`run/service.lock`); both are private (0600).

## Security gateway (applies to every request, including SSE)

| Check | Rule | Status on failure |
|---|---|---|
| Host | exactly one header ∈ {`127.0.0.1:P`, `localhost:P`, `[::1]:P`} (DNS-rebinding defence) | 421 |
| Upgrade / WebSocket | rejected (uvicorn also runs with `ws="none"`) | 400 |
| CORS preflight | `OPTIONS` or any `Access-Control-Request-*` header | 403 |
| `Sec-Fetch-Site` | if present: `same-origin` or `none` | 403 |
| `Origin` | if present must be an allowed origin (`null` and other ports rejected) | 403 |
| Body size | `Content-Length` and streamed bytes ≤ `service.max_request_bytes` (64 KiB) | 413 |
| Authentication | session cookie or CLI bearer token on all non-public routes | 401 |
| Browser mutations | `Origin` required **and** `X-SAFE-CSRF` equal to the session's CSRF token (constant-time compare) | 403 |
| Rate limit | token bucket per principal on mutations (`service.mutations_per_minute`) | 429 |

Responses never carry `Access-Control-*` headers and always carry: CSP `default-src 'none'; script-src
'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self';
frame-ancestors 'none'`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
`Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`,
`X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `Permissions-Policy`.

Public routes (gateway checks still apply): `GET /`, `GET /auth/launch`, `GET /static/{console.js,
launch.js,console.css}`, `GET /api/v1/health`, `POST /auth/launch` (requires a same-origin `Origin`).
OpenAPI/docs endpoints are disabled.

## Session establishment

1. `safe open` inserts a launch token (256-bit, prefix `safel_`) into the state database as a SHA-256
   hash with a 120 s expiry and opens `/auth/launch#t=<token>`. The token is in the **fragment**: it
   is never sent in a request line, logged by the server or leaked through `Referer`.
2. `launch.js` removes the fragment from the address bar and history (`history.replaceState`) and
   POSTs the token once. The server consumes it with a single conditional `UPDATE` (unused and
   unexpired) — replays and expired tokens get 403.
3. The response sets `safe_session` (`HttpOnly; SameSite=Strict; Path=/`; no `Secure` because the
   origin is plain-HTTP loopback) and returns the CSRF token, which the page keeps in memory only.
4. Sessions are stored hashed, expire after `service.session_idle_hours` (12 h) of inactivity
   (sliding) and survive service restarts. `POST /auth/logout` revokes.
5. CLI calls use `Authorization: Bearer <run/cli-token>` (regenerated at every `safe serve`, 0600,
   never given to the browser). Bearer requests need no CSRF token; an `Origin` header, if present,
   must still be allowed.

## Endpoints

| Method & path | Purpose |
|---|---|
| `GET /api/v1/health` | Liveness: `{"status":"ok","service":"safe"}` (no data) |
| `GET /api/v1/service` | Version, PID, capability matrix (simulated adapters; unavailable phases) |
| `POST /api/v1/service/shutdown` | `{"stop_assessments": bool}` |
| `GET /auth/session` | Principal kind and CSRF token for the current session |
| `POST /auth/launch`, `POST /auth/logout` | See above |
| `GET /api/v1/targets` | Registered targets |
| `POST /api/v1/targets` | `{"path","name","attest":true}`; only when `targets.api_registration_roots` is configured and the resolved path lies inside one of them (otherwise 403) |
| `GET /api/v1/assessments` | List |
| `POST /api/v1/assessments` | `{"target","depth","simulate":true,"ref","idempotency_key","authorization_manifest"}` → 201 created / 200 existing; without `"simulate": true` → 412 |
| `GET /api/v1/assessments/{id}` | Status (same document as `safe status --json`) |
| `POST /api/v1/assessments/{id}/stop` | `{"grace_seconds","force","confirm_force"}` (returns immediately) |
| `POST /api/v1/assessments/{id}/resume` | `{"revalidate","retry_failed"}` |
| `GET /api/v1/assessments/{id}/events?after=N&limit=M` | Event replay (JSON) |
| `GET /api/v1/assessments/{id}/events/stream` | SSE; `id:` = event sequence; resume with `Last-Event-ID` (or `?after=`) |
| `GET /api/v1/events/stream` | SSE for all events |
| `GET /api/v1/tools` | Scanner inventory (M3, read-only) |
| `GET /api/v1/assessments/{id}/scans` | Scanner runs with outcomes and coverage (M3, read-only) |
| `GET /api/v1/assessments/{id}/findings[?format=json\|sarif]` | Findings document or SARIF 2.1.0 (M3, read-only). Tool installation, SARIF import and catalog changes are CLI-only owner actions |
| `GET /api/v1/standards` | Catalog descriptors (authority, licence, redistribution, source revision) and imported versions (M2, read-only) |
| `GET /api/v1/assessments/{id}/coverage?catalog=ID[&format=json\|csv][&max_level=N]` | Coverage export of a pinned catalog (M2, read-only; same content as `safe standards coverage`). Catalog import, exclusions and uncertainty decisions are CLI-only owner actions |

Errors: `{"error": {"code", "message"[, "details"]}}`, redacted, never echoing input values or stack
traces; status codes follow [cli-reference.md](cli-reference.md) (404 not found, 409 conflict,
412 prerequisite, 422 validation, 507 insufficient storage).

## Event stream semantics

- Events are durable rows with a monotonically increasing `seq`; the stream polls the database
  (`service.sse_poll_seconds`, 0.5 s) and sends a keep-alive comment every 15 s.
- Reconnecting with `Last-Event-ID: N` replays every event after `N` exactly once.
- Disconnecting a client never affects an assessment (runners are separate processes); tested.
- Session validity is re-checked every 30 s on an open stream; an expired session ends the stream.

## Trust boundary

The gateway defends against **other websites in your browser** (CSRF, DNS rebinding, cross-origin
reads) and **other local user accounts** (0700/0600 state, authenticated API). It does **not**
defend against malicious software already running as your macOS user: such software can read the
state database and token files, connect to loopback and signal your processes. Loopback binding and
browser authorization are not a sandbox. See [threat-model.md](threat-model.md) T22.

## AI sessions (M4)

Read-only views plus stop. Starting, approving, running, exporting and importing are CLI-only in
M4, because they disclose target material or record owner decisions.

| Method | Path | Notes |
|---|---|---|
| GET | `/api/v1/assessments/{id}/ai/sessions` | Sessions of an assessment |
| GET | `/api/v1/ai/sessions/{session}` | Status: state, routes, units, findings by status, limitations, ledger by billing class |
| GET | `/api/v1/ai/sessions/{session}/findings` | AI findings with engine-assigned status; `cvss` is always null |
| GET | `/api/v1/ai/sessions/{session}/manifest` | Disclosure manifest and its hash |
| GET | `/api/v1/ai/ledger[?session=…]` | Usage ledger; `verified_billed_usd` is always null in M4 |
| POST | `/api/v1/ai/sessions/{session}/stop` | Mutation: needs session and CSRF like every mutation |

Session ids are validated (`ais_` + 20 hex characters) before any lookup.

## Dynamic sessions and approvals (M5)

| Method | Path | Notes |
|---|---|---|
| GET | `/api/v1/dynamic/sessions[?assessment=…]` | Sessions |
| GET | `/api/v1/dynamic/sessions/{session}` | Actions, findings, approvals, environment and isolation result, limitations |
| POST | `/api/v1/dynamic/sessions/{session}/stop` | Mutation (session + CSRF): no further dispatch; environment cleaned up |
| GET | `/api/v1/approvals[?session=…&state=…]` | Approval requests with their full binding details |
| POST | `/api/v1/approvals/{approval}/decision` | Body `{"decision": "approve" \| "report_only" \| "deny" \| "stop_assessment" \| "revoke", "confirm": "<binding hash prefix>", "note": "…"}`. Recorded with channel `console_session` (browser session) or `cli_tty` (CLI token); approve requires `confirm` |

Starting and running dynamic sessions stays CLI-only in M5: provisioning runs target code in containers.

