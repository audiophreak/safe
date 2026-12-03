# ADR-0027: Relay-only reachability of isolated replicas and explicit per-environment HTTPS trust

- **Status:** Accepted for M6
- **Date:** 2026-12-02
- **Amends:** ADR-0024 (container runtime isolation) — the edge bridge and gateway are removed
- **Risk:** resolves R-44; records R-48

## Context

In M5 the target was reachable from the host through a gateway container. That container was attached
to the internal network and to an edge bridge, and published on `127.0.0.1`. The M6 probe showed that,
on Docker Desktop, the edge bridge routes IP traffic to the Internet and the LAN even with masquerade
disabled. A compromised gateway would therefore have had an egress path (R-44). The owner did not
accept that residual.

M5 also refused HTTPS runtime destinations, because certificate handling and change detection did not
exist (AC-M5-20).

## Decision

1. **No container has a route out.**
   - Every container of an environment (target, substitutes, relay, browser, ZAP) joins only the
     environment's `--internal` network.
   - No container publishes a port.
   - Static checks (`networks_internal_only`, `no_published_ports`, `no_host_network`) and active
     probes (no default route, failing direct-IP, DNS and host-gateway connections) run before any
     target traffic; the relay and tool containers are probed from inside.
2. **Reachability through `docker exec`.**
   - SAFE starts a relay container: the pinned base image with the hardened profile, sleeping.
   - A loopback listener in the SAFE process spawns `docker exec -i <relay> nc <alias> <port>` for
     each accepted connection. Each listener forwards to one fixed destination and accepts only
     loopback peers.
   - The child processes are terminated through validated identities. Relays close at teardown and at
     process exit.
   - The approval binding uses the logical origin, not the ephemeral listener port.
3. **HTTPS with explicit, per-environment trust.**
   - `tls.mode: safe_test_ca` creates a disposable CA. Its key is discarded after it signs one leaf,
     which is valid for one day and carries the server-name and alias SANs.
   - The client trusts only that CA (never the system store, never "verify off"), checks the server
     name via SNI and pins the leaf. A changed leaf stops the action, and the runtime identity
     includes the leaf.
   - `owner_ca` accepts an owner-supplied CA and pins the first leaf.

## Consequences

- R-44 is mitigated rather than accepted; the evidence is recorded in m6-implementation §2.
- Each new connection costs about 47 ms (`docker exec` start-up). This is acceptable for rate-limited
  testing.
- R-48 (new): while a session runs, another process of the same macOS user can connect to the
  relay's loopback port and reach the synthetic replica. Same-user malware is outside SAFE's
  defended boundary. The relay reaches only one fixed internal destination.
- HTTPS replicas with SAFE's test CA are supported. Staging/production HTTPS destinations still
  need an explicit trust entry; using the system trust store for them is not implemented.
