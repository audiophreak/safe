# M6 implementation — SAFE Console and M5 web-testing completion

Status: implemented and locally validated on 2026-12-02, against SAFE's synthetic reference
applications only. M6 stops at its acceptance gate.

What M6 did not do:

- no operational assessment of any real application;
- no production access, real AI inference, Fable probe or metered request;
- no credential change and no native exploit execution;
- no global Docker setting, global system package, `sudo` or paid service;
- no macOS VM download or provisioning;
- no remote repository, push or publication.

Design records:

- [ADR-0026](adr/0026-console-serving-and-csp.md): console serving and CSP;
- [ADR-0027](adr/0027-relay-reachability-and-https-test-trust.md): relay reachability and HTTPS test trust (R-44);
- [ADR-0028](adr/0028-runtime-browser-and-zap-adapters.md): runtime browser and ZAP adapters.

Operations: [console-operations.md](console-operations.md). Future VM work:
[macos-vm-provisioning.md](macos-vm-provisioning.md).

## 1. What was built

| Area | Where | Content |
|---|---|---|
| R-44 mitigation | `runtime/relay.py`, `runtime/environment.py`, `runtime/isolation.py` | The M5 gateway and edge bridge are **removed**. Every container sits only on the environment's `--internal` network; none publishes a port.<br>SAFE reaches services through an in-process loopback relay: `docker exec -i <relay> nc <alias> <port>` per connection, one fixed destination, loopback clients only.<br>The relay container is the pinned base image with the hardened profile; its egress is probed from inside. The probe now also checks for a default route |
| HTTPS replicas | `runtime/tlsca.py`, `runtime/spec.py` (`tls`), `dynamic/http.py` (`TlsTrust`) | Per-environment disposable EC P-256 CA (key discarded after signing) and leaf, delivered through `{tls_cert}`/`{tls_key}`.<br>The client trusts **only** that CA, checks the server name via SNI and pins the leaf; a different leaf raises `CertificateChanged` and stops the action. HTTPS without explicit trust is refused.<br>`owner_ca` mode: the owner supplies the CA, and the first leaf is pinned |
| Stable approval binding | `dynamic/session.py` | Destinations are the logical origin (`https://app.replica.test:8443`), not an ephemeral port. The identity adds the relay container id and the TLS leaf |
| Runtime tools | `runtime/tools.py`, `safe runtime tools install/status/remove` | Receipt-verified images:<br>• `safe-tool/safe-browser:158.0.8127.36-r0`: Alpine `chromium-headless-shell`, signed APKs;<br>• `safe-tool/safe-zap:2.17.0`: ZAP 2.17.0 release zip (publisher SHA-256 `94c8f767…`) on OpenJDK 21 JRE.<br>Built on the digest-pinned base; never pulled at run time |
| Browser adapter | `dynamic/runtime_tools.py` | Chromium in a hardened container on the internal network, statically verified and egress-checked before use, removed after every action.<br>Playwright `connect_over_cdp` through the relay. Chrome resolves only the target names; Playwright routes abort every other origin. Service workers and downloads blocked; HTTPS trusts only the environment leaf key (`--ignore-certificate-errors-spki-list`) |
| ZAP adapter | `dynamic/runtime_tools.py` | `java -jar zap … -cmd -silent -autorun <SAFE-built plan>` in a hardened container; in-container egress self-check aborts the scan if any route exists.<br>`baseline` = requestor + spider (no forms) + passive; `active` adds `activeScan` (low strength, one thread, delayed). `assert_plan_mode` refuses active jobs in passive plans |
| Operations | `dynamic/operations.py` | `browser.observe` (P2, DAST passive), `browser.dom_xss` (P3, benign canary), `zap.baseline` (P2, DAST passive), `zap.active_scan` (P3, DAST active).<br>Scanner alerts become **suspected** findings; a scanner never confirms. Production sessions refuse browser and ZAP outright |
| Console API | `service/console_api.py`, `service/app.py` | Dashboard, plan, runtime and environment detail, AI providers, settings, audit, assessment overview, unified findings, assessment-scoped evidence, dynamic start/run/finish/resume (detached executor `dynamic/executor.py`).<br>Owner documents failing validation → 422 with field locations only |
| Console serving | `service/app.py`, `service/security.py` | Static export under `service/console/` (79 files, 1.0 MB) served by FastAPI: allowlisted characters and types, no traversal, no symlinks, HEAD supported.<br>Per-page CSP with the exact SHA-256 of each inline bootstrap script (no `'unsafe-inline'`); the internal hash header never leaves the gateway |
| SAFE Console | `console/` (Next.js 16 static export, React 19, TypeScript, Tailwind 4, Developer Platform pins) | Dashboard, New assessment (plan before start), Assessments, Monitor (SSE, controls, dynamic start), Dynamic session, Approval queue, Findings & evidence, Targets & isolation, Audit trail, Settings.<br>Dark mode (not persisted); responsive; no browser storage |
| Startup/shutdown | `safe console`, `safe console stop` | One command initializes if needed, starts the detached loopback service and opens a one-time sign-in URL; one command stops it |
| Build | `tools/build_console.py` | `npm ci` (install scripts disabled) → `next build` → verification (no source maps, home paths, e-mail strings, inline styles or unexpected types) → per-file sync into the package with a SHA-256 manifest |

### Defects found and fixed during M6

| Defect | Fix |
|---|---|
| `controller.status_dict` and `list_assessments` labelled every assessment `simulated: true`, including static assessments with real scanners (honesty defect from M1) | Derived from the mode; regression test |
| `minimal_env` dropped `SAFE_TOOLS_DIR`, so a service started with a tools override spawned runners that looked elsewhere | Passed through; found by the real-scanner console E2E |
| `connect()` raced with WAL checkpoints: a side file deleted between `exists()` and `lstat()` gave a 500 under concurrent console polling | A vanished side file is ignored; present files are still checked |
| Production sessions accepted a P3–P5 *selection* (only the effective level was capped) | Refused at session start (AC-M6-10); capping kept as defence in depth |
| Chrome forces HTTPS for the single-label host `app` (HSTS-preloaded TLD) | Fixture alias renamed; HTTPS upgrade features disabled for the replica browser; limitation recorded |
| Python's strict X.509 verification rejects certificates without key identifiers | Test PKI adds SKI/AKI; strict mode kept |
| Next's client router probes pages with HEAD | Console route accepts HEAD |

## 2. R-44: disposition and evidence

**Finding (M6 prototype, 2026-12-02).** M5 attached the gateway to an edge bridge. With masquerade
disabled, Docker Desktop still routed IP traffic from that bridge to the Internet and the LAN (probe
connections to a public address and to the LAN router succeeded). The `--dns 127.0.0.1` setting
blocked name resolution only.

**Disposition: mitigated (not accepted).** The edge bridge and gateway are gone.

| Aspect | M6 state |
|---|---|
| Gateway exposure | None. No container publishes a port; no bridge with a route out is attached |
| Trust boundary | The SAFE process (host, loopback listener) ↔ `docker exec` ↔ relay container (internal network) ↔ target alias |
| Reachable destinations | From any SAFE container: only the environment's internal network (target, substitutes, relay, tool containers). From the host listener: exactly one internal `alias:port` per relay |
| Verification | Static: `networks_internal_only`, `no_published_ports`, `no_host_network` for every container. Active probe on the internal network: no default route, public IP and DNS fail, `host.docker.internal` fails. Relay probe (`docker exec`): no default route, two public IPs fail, host gateway fails. Tool containers: the same egress checks before every use |
| Failure modes | Relay container missing or stopped → `RuntimeBlocked`, no request sent. Docker CLI unavailable → session BLOCKED. Relay replaced outside SAFE → identity check refuses the next action |
| Compensating controls | Loopback listener (127.0.0.1, ephemeral port, peer address checked); per-connection child processes signalled only through validated identities; relays closed at teardown and at process exit |
| Remaining risk (R-48) | Any local process of the same user can connect to an active relay's loopback port while a session runs and reach the synthetic replica. The relay forwards to one fixed internal destination only. Same-user malware is outside SAFE's defended boundary (threat model) |

Measured: relay round trip ≈ 47 ms per connection (`docker exec` start). The 31 M5 dynamic tests pass
unchanged on the relay design (4.5 min).

## 3. HTTPS runtime targets (AC-M5-20 completion)

- **Trust.** Per environment, SAFE creates a CA valid for one day with `pathLen 0`, plus a leaf with the
  SANs `server_name` and the alias, `serverAuth` only, and SKI/AKI. The CA key is destroyed after
  signing. The client context uses `cadata` (no system store), TLS ≥ 1.2, `check_hostname`, and SNI from
  the trust entry. TLS verification is never disabled.
- **Pinning.** The leaf SHA-256 is pinned. A changed leaf raises `CertificateChanged` (tested on a
  loopback TLS server and on the HTTPS replica). Every exchange records protocol, cipher, leaf hash and
  trust statement.
- **Identity.** The baseline identity includes the leaf hash; `verify_identity` refuses a changed
  certificate.
- **Probe.** The isolation probe checks HTTPS reachability with `--cacert` for the environment CA only.

## 4. Browser and ZAP containment

| Control | Browser | ZAP |
|---|---|---|
| Network | Internal network only (verified statically and by in-container probe) | Same; in-container self-check aborts the scan (`exit 97`) before ZAP starts |
| Destinations | Chrome resolves only the target names; Playwright aborts other origins (recorded as `blocked_requests`) | Context includes only the logical origin; ZAP has no route elsewhere |
| Privileges | uid 101, no capabilities, `no-new-privileges`, read-only root, tmpfs, 1 GiB memory, 512 PIDs | uid 101, same profile, 1.5 GiB memory (heap 768 MiB) |
| Authorization | `browser.observe` P2; `browser.dom_xss` P3 (injection canary) | `zap.baseline` P2 (passive); `zap.active_scan` P3 + DAST_ACTIVE; plan builder and `assert_plan_mode` refuse active jobs below active mode |
| TLS | `--ignore-certificate-errors-spki-list=<environment leaf SPKI>`: explicit, per environment | ZAP does not validate the replica certificate (ZAP design); contained by the network |
| Lifetime | One container per action; removed and verified absent | Same |
| Production | Refused | Refused |

**Evidence (2026-12-02).**

- A page requesting `http://1.1.1.1/x` and SAFE's internal canary → both aborted and recorded.
- The benign canary executed on the vulnerable twin (finding `reflected_xss` runtime-confirmed after
  engine reproduction). It never executed on the hardened twin, including over HTTPS.
- ZAP baseline and active scans ran on the replica, with egress checks `default_routes 0`. Alerts were
  recorded as suspected findings; nothing above suspected came from ZAP alone.
- With `zap: active` under P2, `zap.active_scan` was **DENIED** and never dispatched. It was also denied
  under a P2 manifest ceiling.

## 5. Console security (independently tested)

| Control | Test |
|---|---|
| Host/Origin/CSRF/session/launch-token replay | M1 suite unchanged; console E2E: cross-origin-style mutation without CSRF → 403; launch URL replay in a second browser → refused; anonymous browser → sign-in page only, every API 401 |
| Strict CSP | Every page served with exactly its own inline-script hashes (set equality); no `'unsafe-inline'`/`'unsafe-eval'`; no inline styles in the export; zero CSP violations in every E2E test |
| Static file serving | Traversal (`..`, encoded), dotfiles, wrong case, unknown types, the manifest file, symlinks inside the export → 404 |
| Authorization of new routes | Every new GET requires a session or CLI token; every new POST requires session + Origin + CSRF; forged cookies refused |
| Hostile content | Target files, event payloads and evidence carrying `<img onerror>`/`<script>` render as text; `window.__safe_xss` stays undefined; no dialogs |
| Evidence scoping | Another assessment's evidence id → 404 (indistinguishable from missing); ids validated; content redacted and wrapped in JSON |
| Browser storage | `localStorage`/`sessionStorage` empty, `document.cookie` empty (HttpOnly) on every page |
| Approvals | Typed confirmation enforced by the backend; stale tab's decision → backend conflict; P4 vs P5 shown distinctly; revoke; report-only; decisions recorded with `console_session` channel |
| Production | P3 for a production manifest refused through the console; banner on the session page |

## 6. Storage budget (owner authorization: 3 GiB)

| Item | Measured |
|---|---|
| `console/node_modules` (637 packages, signatures verified) | 618.6 MB |
| Build caches `console/.next` + `console/out` | 37.6 MB |
| Packaged export (`service/console`) | 1.2 MB |
| Playwright 1.65.2 + greenlet (Python) | 162.5 MB |
| cryptography 50.0.2 | 11.0 MB |
| Host headless shell 159.0.8154.6 + FFmpeg (console validation only) | 214.0 MB |
| `safe-tool/safe-browser` (Docker unique size) | 1022 MB |
| `safe-tool/safe-zap` (Docker unique size; content ≈ 500 MB, containerd counts layer blobs too) | 882 MB |
| **Total** | **≈ 2.95 GB (2.75 GiB)**, within 3 GiB (3.22 GB) |

Not installed: additional browsers, official ZAP images (`zap-stable` arm64 is ~1.05 GB compressed;
`zap-bare` is amd64-only), Node.js (already present on the host for builds; not needed at runtime).

## 7. Validation (see the PROJECT-STATUS ledger for exact runs)

New tests:

- `test_m6_runtime.py` (11): TLS trust and pinning, test PKI, relay, HTTPS replica end to end, browser
  containment and canary, hardened twin over HTTPS, ZAP plan modes, active scan refused under passive
  authorization, real ZAP baseline + active scan, production refusal;
- `test_m6_console.py` (33 cases): serving, CSP, authorization, read models, evidence scoping, hostile data,
  plan;
- `test_m6_console_e2e.py` (8, real `safe serve` + Playwright):
  - navigation at desktop and mobile sizes, dark mode, storage;
  - unauthenticated access and launch replay;
  - register → plan → start → monitor → refresh → stop/resume/force-stop gating;
  - hostile content;
  - approvals P4 with concurrent tabs, revoke and report-only;
  - P5 labelling;
  - production banner and P3 refusal;
  - real scanners → HTTPS isolated replica with the browser adapter → verified cleanup;
- frontend: Vitest 8 tests; ESLint (React rules, `react/no-danger` as error); `tsc --noEmit`; Prettier.

UI evidence: screenshots in `~/SecurityAssessments/planning/m6-ui/` (outside the repository).
