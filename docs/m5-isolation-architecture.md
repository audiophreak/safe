# M5 isolation architecture for dynamic testing and exploit validation

> **M6 amendment (2026-12-02).** The gateway and edge bridge described below were **removed** (R-44). Every
> container now sits only on the internal network and SAFE reaches it through a `docker exec` relay
> ([ADR-0027](adr/0027-relay-reachability-and-https-test-trust.md), m6-implementation §2).

> **M5 status (2026-12-02).** The I2 boundary for web/API targets is **implemented and verified**
> as `container_i2` ([ADR-0024](adr/0024-container-runtime-isolation.md)).
>
> - Docker Desktop Linux VM.
> - An internal network with no egress, and a loopback-only gateway.
> - Non-root, no capabilities, `no-new-privileges`, read-only root, cgroup memory/CPU/PID limits.
> - No mounts and no Docker socket.
> - Verified by static inspection plus an active probe before any target traffic.
>
> **I3 (disposable macOS VM) is not available.** There is no VM tool and no macOS image, and a
> download needs owner authorization (see `safe runtime check`). Native execution and native
> exploit validation stay disabled. The scanner sandbox is not used for targets.
>
> Measured per replica: provision 2.4 s, teardown 1.6 s, ~10 MiB real memory (limits 256 MiB),
> ~35 KB extra image layers.
>
> The original design text follows (prepared in M4).

Status (M4): **design only** (prepared in M4). M4 performs no dynamic
testing, executes no target code and validates no exploit. This document carries forward the
accepted designs (ADR-0012, ADR-0017…0021, [dynamic-testing-architecture.md](dynamic-testing-architecture.md),
[targets-and-testing-policies.md](targets-and-testing-policies.md)) and records what M3/M4 taught.

## 1. Why the scanner sandbox is not enough

M3 runs third-party *scanners* under a per-job `sandbox-exec` (Seatbelt) profile (ADR-0020). That
profile is acceptable for trusted, pinned tools that read a snapshot. It is **not** an isolation
boundary for running untrusted application code:

| Limitation (verified or documented in M3) | Consequence for dynamic testing |
|---|---|
| `sandbox-exec` is deprecated by Apple (still functional on the M3 host) | It may change or disappear without notice; no long-term guarantee |
| File *metadata* is readable everywhere under the profile | Target code could map the host's file system |
| **Memory is not capped** (RLIMIT_AS/RSS ineffective on macOS) | A hostile or buggy target can exhaust host memory |
| **Escaped-process attribution is incomplete**: a process that clears its environment token and leaves its process group within one sweep interval is not found | SAFE cannot claim complete termination of target-spawned processes |
| Shared kernel, same user, same login session (Keychain, TCC grants, user LaunchAgents reachable by design of macOS) | Kernel or sandbox escapes, or misuse of user-scoped services, compromise the owner's account |
| No network namespace on macOS; Seatbelt network rules are all-or-nothing per profile | Fine-grained egress needs a proxy boundary outside the process |

Therefore: **untrusted application execution and exploit validation never run on the host under
Seatbelt alone.**

## 2. Isolation levels and environments (unchanged design, ADR-0017/0018)

| Level | Environment | Used for |
|---|---|---|
| I0 | Host, no target execution | Static analysis (M3), AI review (M4) |
| I1 | Host process under Seatbelt + SAFE supervision | Trusted tools only (scanners); **not** target code |
| I2 | Disposable container/VM-backed runtime for web/API targets (Linux VM via the macOS Virtualization framework, or a container runtime inside a VM), internal network, SAFE egress proxy | Running web applications and APIs built from the snapshot; P1–P3 dynamic tests |
| I3 | **Disposable macOS VM** (Virtualization framework, APFS clone of a golden image, no shared folders except a one-way evidence channel, no host Keychain, no Apple ID) | Native macOS app execution, entitlement/TCC behaviour, exploit validation for native targets |

Exploit validation (P4/P5) requires I3 for native targets and I2 for web targets, an approval
bound to the exact action (ADR-0019, APR-01…13), a current authorization manifest and identity
checks of the target build and runtime (TGT-09/10). Production targets stay limited to P1/P2 in
v1; production exploitation and destructive testing remain disabled.

## 3. Controls carried into M5

| Control | Requirement |
|---|---|
| Policies P1–P5 | Aggressiveness independent of depth and authorization (ADR-0018); default P1 |
| Isolation I0–I3 | Risk-proportional (ISO-01…03); the plan shows the required level and refuses to run below it |
| Identity checks | Target build hash/code signature, runtime endpoint fingerprint, environment lifecycle (ENV-01…05) re-verified before every action |
| Approvals | Per action, bound to the action hash, expiring, single-use (APR) |
| Network | Destination allowlist enforced by the SAFE egress proxy (NET-01…05); container/VM networks internal by default |
| AI-directed testing | Models only *propose* (M4 already records proposals and denies permission requests); the engine authorizes and executes (AIDYN-01…04) |
| Evidence | Runtime confirmation only from engine-evaluated assertions on captured evidence (EVD-07…09); model narrative never proves a finding |

## 4. Unresolved items that M5 must decide or measure

M5 outcome per item:

1. **Memory.** Bounded by cgroup v2 in container_i2. An OOM kill was observed and detected by the
   watchdog, which triggers a reset. Native host helpers: not applicable (no native runtime).
2. **Attribution.** Complete for containers: removing the container ends every process. The host
   side runs no target processes.
3. **`sandbox-exec`.** Unchanged: scanners only.
4. **VM provisioning.** Not measured: no VM capability is installed (owner decision).
5. **Golden image.** Not applicable yet.
6. **Evidence channel.** The container_i2 evidence path is HTTP exchanges captured by SAFE on the
   host side. There are no shared folders.

Original list:

1. **Memory controls.** macOS offers no effective per-process memory limit for unprivileged
   processes. M5 must bound memory by VM/container sizing (I2/I3) and add a supervision watchdog
   (RSS sampling with termination) for any remaining host-side helper.
2. **Escaped-process attribution.** Process-group plus environment-token sweeps are best effort.
   Inside I2/I3 the VM boundary makes attribution complete (destroying the VM ends everything);
   any host-side component must keep the M3 sweep and report "termination not provable" honestly.
3. **`sandbox-exec` deprecation.** Track Apple's replacement path; keep containment checks
   (`containment_unavailable`) fail-closed; prefer VM-level isolation for anything new.
4. **VM provisioning cost and licensing.** macOS guest images and Virtualization-framework limits
   (two concurrent macOS VMs per host per Apple's licence) must be measured on the owner's host.
5. **Golden-image integrity.** Signed/hashed base images, APFS clone per run, verified reset.
6. **Evidence channel.** One-way, size-capped, hashed export from guest to host; no shared folders.

## 5. Explicitly not done in M4

No dynamic testing, no target execution, no exploit validation, no runtime adapters, no VM or
container provisioning. Simulated runtime adapters from M1 remain labelled simulated.
