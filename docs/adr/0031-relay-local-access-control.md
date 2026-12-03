# ADR-0031: Relay local access control (R-48): private Unix socket with peer-PID admission, token-checked TCP for DevTools

- **Status:** Accepted for M7 (supersedes the host-side listener part of ADR-0027)
- **Date:** 2026-12-03
- **Relates to:** ADR-0027 (relay reachability), ADR-0028 (browser over CDP)

## Context

The owner did not permanently accept R-48. During an M6 session, any local process could connect to the
relay's ephemeral `127.0.0.1` port. That covers same-user malware, other local users and web pages in the
owner's browser (loopback fetches, DNS rebinding).

## Decision

1. **`unix` transport (default; SAFE's own HTTP client).**
   - A Unix-domain socket in a fresh `mkdtemp` directory (0700, socket 0600).
   - Every accepted connection's kernel-reported peer PID (`LOCAL_PEERPID` on macOS, `SO_PEERCRED` on
     Linux) must be the SAFE process. Otherwise the connection is closed *before* any `docker exec` is
     spawned.
   - Unknown platforms fail closed.
2. **`tcp_token` transport (only Playwright's DevTools connection, which needs TCP).**
   - A `127.0.0.1` listener.
   - The first HTTP request of every connection must carry `X-SAFE-Relay-Token`: 256 random bits held
     only in the SAFE process and compared in constant time.
   - The request must also have exactly one loopback `Host` and **no** `Origin` header.
   - Nothing is forwarded until this check passes.
3. **Both transports:**
   - limit concurrent connections (default 16), connection lifetime (900 s) and idle time (300 s);
   - keep the destination (container, alias, port) fixed by SAFE at creation, so client bytes are only
     payload;
   - remove their private directory when stopped.

## Threat model

| Adversary | Before (M6) | Now |
|---|---|---|
| Web page in the owner's browser (fetch to loopback, DNS rebinding) | could connect to the port; most HTTP payloads forwarded | **Blocked.** Browsers cannot open Unix sockets; on the DevTools port every request lacks the token or carries `Origin`/non-loopback `Host` |
| Another local macOS user | could connect to the loopback port | **Blocked.** The socket directory is 0700; the DevTools port requires the in-memory token |
| Same-user malware | could connect | **Blocked from the socket** (peer PID must be SAFE). On the DevTools port it needs the token, which never leaves SAFE's memory. **Residual:** a same-user process able to inspect or inject into SAFE's memory (debugger rights) is outside the defended boundary |

## Consequences

- R-48 is reduced to that residual, which needs the owner's decision; the risk is not accepted by default.
- Validated by `tests/test_m7_relay.py` (admission, refusals spawning nothing, fixed destination, limits,
  cleanup, Unix-route HTTP client) and by the Docker-backed HTTPS, browser and ZAP end-to-end tests.
