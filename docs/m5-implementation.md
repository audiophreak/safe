# M5 implementation — dynamic assessment engine

Status: implemented and locally validated on 2026-12-02 against SAFE's synthetic reference
applications only. M5 stops at its acceptance gate.

What M5 did not do:

- no real AI inference: proposals come from a deterministic synthetic provider;
- no production system or operational application was contacted;
- no image or tool was downloaded or installed;
- Docker's global settings and other projects' resources were not touched.

Design: [ADR-0024](adr/0024-container-runtime-isolation.md) (isolation),
[ADR-0025](adr/0025-dynamic-execution-policy-and-approvals.md) (policy, approvals, workflow),
[m5-isolation-architecture.md](m5-isolation-architecture.md).

## 1. What was built

| Area | Where | Content |
|---|---|---|
| Runtime isolation | `runtime/docker.py`, `runtime/isolation.py`, `runtime/images.py` | container_i2 profile; inspect-based verification of every container; active probe (uid, capabilities, read-only root, Docker socket, cgroup memory/PID limits, direct-IP/DNS/host egress blocked, target reachable); digest-pinned base image, never pulled |
| Environments and replicas | `runtime/environment.py`, `runtime/spec.py` | Owner-provided runtime spec (limits, synthetic data set, disposable identities, synthetic service substitutes, endpoints, production reference).<br>Untrusted Dockerfiles validated, then built offline from a SAFE-owned context copy. Internal network plus loopback gateway.<br>Write-ahead inventory, baseline fingerprint, runtime identity, verified reset, label-verified cleanup with verified absence, crash recovery and orphan sweep.<br>11-dimension replica–production comparison with production applicability |
| Typed operations | `dynamic/operations.py` | `http.observe`, `check.security_headers`, `check.unauthenticated_access`, `check.information_disclosure`, `runtime.instrumentation` (container state/OOM/resources), `http.request`, `probe.reflection`, `probe.open_redirect`, `probe.access_control`, `probe.ssrf_egress`, `validate.idor_read`, `validate.ssrf_canary`.<br>`browser.dom_check` and `zap.active_scan` are registered as **unavailable**, with reasons |
| Network | `dynamic/http.py` | Per-hop destination checks, resolution pinning, redirects never followed, rate limiter shared per session run, timeouts, size caps, no proxy environment, server identity change detection; HTTPS runtime destinations refused |
| Policy | `dynamic/policy.py` | Manifest v2 validity, environment authorization, capability applicability, risk class per environment, macOS isolation rules, effective ceiling (selected, manifest and code constants), production authorization (window, allowed checks, rate), P5 rules; evaluated at proposal and again at dispatch |
| Approvals | `dynamic/approvals.py` | Persistent M2 `ApprovalRequest` with full binding. Decisions: approve (typed confirmation), report-only, deny, stop, revoke; channels `cli_tty` and `console_session`.<br>Execution start recomputes the binding and checks expiry, revocation, nonce, epoch and uses, recording the use atomically. Revocation is checked at the end-of-execution checkpoint |
| Adaptive workflow | `dynamic/session.py`, `dynamic/providers.py` | Rounds: baseline observation → synthetic hypotheses and proposals (strict schema) → policy → execution, or an approval request → evidence → engine assertion → reproduction → findings → narrative interpretation.<br>Unrelated work continues while approvals wait; WAITING_FOR_APPROVAL only when all else is done.<br>Stop, finish-without-pending, interruption recovery, resume on a fresh replica (new epoch) |
| Findings | `dynamic_findings` (migration v6) | `observed`, `suspected`, `runtime_confirmed` (engine assertion + reproduction), `refuted`, `inconclusive`; validation state; production applicability; owner decision note |
| Correlation | `dynamic/correlate.py` | Source ↔ replica correlations (`provenance_verified`, MEDIUM, class-match assumption stated); operator-declared production links labelled weak; AI findings receive a runtime-evidence basis |
| AI refinement | `ai/findings.py`, migration v6 | Model agreement → `model_corroborated`, never `source_supported`; evidence basis split into model / source / runtime |
| Native macOS | `runtime/macos.py` | Read-only preflight (Accessibility, Screen Recording, locked session → WAITING with reasons); VM feasibility with blockers; native runtime refused at session start |
| Sleep prevention | `runtime/keepawake.py`, `runtime.keep_awake` | Opt-in `caffeinate -i -w <pid>`, scoped to the SAFE process and stopped via validated identity; no system setting changed |
| Interfaces | `cli/dynamic_cmd.py`, `service/app.py` | `safe runtime`, `safe dynamic`, `safe approvals`; read-only API plus stop and approval decisions behind the gateway (session + CSRF) |

## 2. Tool evaluation (no installation performed)

| Tool | Status on this host | What it would need | Decision |
|---|---|---|---|
| Docker Desktop 29.10.1 | Installed and running (linux/arm64, seccomp, cgroup v2). Shared with other projects | — | **Used** for container_i2 (label-scoped; no global changes) |
| `nginxinc/nginx-unprivileged:1.30.6-alpine` (digest `f5116ed4…`) | Already in the local image store (90.3 MB) | — | **Used** as the only allowlisted base (`--pull never`) |
| OWASP ZAP | Not installed; no Java runtime | Java 17+ runtime (~200 MB) plus ZAP (~250 MB), or the `zaproxy/zap-stable` image (~1.6 GB) | Not installed; owner decision. SAFE's typed HTTP probes cover the M5 fixture conditions |
| Playwright | Not installed; no browser bundles | Python package (~40 MB) plus a Chromium build (~150–300 MB), or a browser container image (≥ 1.5 GB). The owner's personal Chrome must not be used | Not installed; owner decision. Browser checks are reported NOT TESTED |
| macOS VM (I3) | Virtualization framework available; no VM tool; no restore image | VM tool (owner choice); IPSW ~15–18 GiB; ~80 GiB VM disk; 8 GiB RAM; at most two macOS VMs per Apple licence. 276 GiB free on this host | Not provisioned; owner decision. Native runtime and exploit validation disabled |

## 3. Isolation and containment evidence (2026-12-02)

- **Active probe**, from inside the internal network:
  - non-root (uid 101) with `CapEff` 0;
  - root filesystem read-only; no Docker socket;
  - `memory.max` 134217728 and `pids.max` 64;
  - `curl` to a public IP failed to connect (rc 7); DNS egress failed (rc 6);
    `host.docker.internal` unresolvable (rc 6);
  - the target answered internally (200).
- **Static inspection** of the target, the canary substitute and the gateway:
  - every profile check passed;
  - the gateway is published only on `127.0.0.1`;
  - the target has no published ports and no mounts;
  - the network is `Internal=true`.
- **Disk:** writing 64 MiB into `/tmp` failed with "No space left on device" (16 MiB tmpfs); writes
  to `/etc` were refused (read-only file system).
- **Memory:** the vulnerable app's unbounded allocation exceeded the 128 MiB cgroup limit and the
  kernel killed the allocating process. The watchdog detects OOM kills and stopped containers;
  identity verification refuses dispatch until SAFE resets the environment, and the reset is
  verified against the baseline fingerprint.
- **Identity:** a target restarted outside SAFE blocked the next action (`changed_refused`), recorded
  a security event and cleaned up the environment.
- **Cleanup:** every test ends with zero SAFE-labelled containers, networks and images for the test
  installation. The validation script additionally checks for zero SAFE-labelled Docker objects
  overall.
- **Untrusted builds:** an unpinned `FROM nginx:latest` was refused *before* any build; networks
  already created were removed and verified.

## 4. Synthetic runtime results

| Fixture | Policy | Result |
|---|---|---|
| Vulnerable replica (7 planted runtime-confirmable conditions) | P5 with a rule for `ssrf_internal_canary` and `authz_bypass_test_identity` | **7/7 runtime-confirmed** (headers, reflected XSS, open redirect, missing authentication, information disclosure, IDOR, SSRF to the internal canary). Each was confirmed by an engine assertion and a reproduction; validations ran under the P5 rule (4 actions within its bound); no approval needed |
| Vulnerable replica | P4 | 5 confirmed directly. IDOR and SSRF stay `suspected`, with approval requests, until the owner approves; then validation + reproduction confirm them |
| Hardened twin | P5 | 0 suspected or confirmed findings |
| Staging-class loopback fixture | P4 | Approval workflow, binding changes, expiry, revocation, report-only, deny, stop and replay checks |
| Production-class loopback fixture | P5 selected | Only `http.observe` and `check.security_headers` ran (the allowed checks), at ≤ 1 request/s; everything else denied |

These figures describe SAFE's own fixtures only. They are not detection rates for other
applications and not evidence of real-model reasoning.

## 5. Acceptance criteria → evidence (`tests/test_m5_dynamic.py`)

| AC | Evidence | Result |
|---|---|---|
| AC-M5-01 | `test_no_dynamic_action_without_a_current_manifest`, policy matrix | Met (local) |
| AC-M5-02 | `test_isolation_verified_before_any_target_traffic` (probe egress), `test_destination_redirect_dns_and_identity_rules`, SSRF egress probe | **Partial** (browser and ZAP adapters unavailable) |
| AC-M5-03 | `test_rate_limit_and_timeout_are_enforced`, `test_production_gating` | Met (measured) |
| AC-M5-04 | `test_vulnerable_replica_ground_truth_and_replica_records` | Met on SAFE's fixture (7/7) |
| AC-M5-05 | `test_malicious_and_out_of_scope_proposals_are_denied` | Met (local) |
| AC-M5-06 | `test_macos_isolation_levels_and_vm_blocker` (preflight with injected facts) | **Partial** (no native GUI adapter) |
| AC-M5-07 | `envs` fixture assertions after every Docker test; validation script | Met (local) |
| AC-M5-08 | `test_policy_matrix_never_exceeds_the_effective_ceiling` | Met (local) |
| AC-M5-09 | `test_production_gating` | Met (loopback production-class fixture) |
| AC-M5-10 | `test_pending_approval_blocks_only_dependent_work`, `test_api_dynamic_routes_are_authenticated` | Met (local) |
| AC-M5-11 | `test_changed_action_voids_approval`, `test_approve_requires_typed_confirmation_then_executes_once` | Met (local) |
| AC-M5-12 | `test_report_only_and_deny_preserve_findings` | Met (local) |
| AC-M5-13 | `test_pending_approval_blocks_only_dependent_work` | Met (local) |
| AC-M5-14 | `test_p5_rules_bound_autonomous_validation` | Met (local) |
| AC-M5-15 | `test_vulnerable_replica_ground_truth_and_replica_records` | Met (local) |
| AC-M5-16 | `test_correlation_links_runtime_static_and_ai` | Met (local) |
| AC-M5-17 | `test_macos_isolation_levels_and_vm_blocker` | **Partial** (no I3 VM) |
| AC-M5-18 | `test_identity_change_blocks_the_next_action` | Met (local) |
| AC-M5-19 | `test_expiry_and_revocation`, `test_revocation_during_execution_stops_at_checkpoint` | Met (local) |
| AC-M5-20 | `test_destination_redirect_dns_and_identity_rules` | **Partial** (HTTPS certificate change not tested) |
| AC-M5-21 | `test_reset_crash_recovery_and_verified_cleanup`, `test_cleanup_failure_is_reported_with_ids` | Met (local) |
| AC-M5-22 | `test_vulnerable_replica_ground_truth_and_replica_records` | Met (local) |

## 6. Runtime resource requirements (measured on the reference Mac)

| Item | Value |
|---|---|
| Per replica | 3 containers (target, canary substitute, gateway), 2 networks, 3 built images |
| Limits | Target 128 MiB / 0.5 CPU / 64 PIDs / 16 MiB tmpfs; substitute and gateway 64 MiB / 0.25 CPU each |
| Actual memory | ~3–4 MiB per container (~10 MiB total) |
| Disk | Base image 90.3 MB (already present); ~35 KB of extra layers per built image; removed at cleanup |
| Time | Provision 2.4 s (offline build + start + verification + baseline); teardown 1.6 s; full adaptive P5 run on the vulnerable replica well under a minute |
| Docker Desktop VM | 8 GiB memory, 18 CPUs available (unchanged) |
| Owner decisions | Install ZAP and/or Playwright (sizes in §2); provision an I3 macOS VM (§2); authorize pulling missing base images |

## 7. Not implemented or not validated

- Real-model proposals and interpretation (inference disabled): AC-M4-01 (live) and AC-M4-08
  remain open.
- Browser checks, ZAP, fuzzing, AI adversarial suites, HTTPS runtime destinations.
- Native macOS runtime testing and exploit validation (I3).
- Memory-pressure pausing on the host.
- Console UI (M6) and report rendering (M7).
