# ADR-0024: Container runtime isolation (container_i2) for web/API targets; native VM deferred

- **Status:** Accepted for M5; **amended by ADR-0027 (M6)**: the edge bridge and gateway are removed; reachability is relay-only (R-44)
- **Date:** 2026-12-02
- **Relates to:** ADR-0017/0018 (targets, policies), ADR-0020 (scanner containment), docs/m5-isolation-architecture.md

## Context

Dynamic testing executes untrusted target code. The M3 scanner sandbox (`sandbox-exec`) is
deprecated, leaves file metadata readable, has no memory limit and cannot prove that escaped
processes are terminated. It is not a runtime isolation boundary.

The owner's Mac has Docker Desktop 29.10.1 (Linux VM, linux/arm64; seccomp, cgroup v2,
user/pid/net namespaces). The installation is **shared with other projects**. The official
`nginxinc/nginx-unprivileged:1.30.6-alpine` image (non-root, with the njs scripting module) is
already present locally, pinned by digest. There is no macOS VM tool and no macOS restore image,
and downloading one (~15–18 GiB) is not authorized.

## Decision

1. **container_i2 for web/API targets.**
   - Every target runs in SAFE-owned Docker containers inside Docker Desktop's Linux VM.
   - Each environment gets two networks: an `--internal` network (no route out) for the target and
     its synthetic service substitutes, and an edge bridge. A SAFE-configured gateway (nginx with a
     fixed upstream) is attached to both and published on `127.0.0.1` only.
   - Every container runs with:
     - a non-root numeric user, `--cap-drop ALL` and `no-new-privileges`;
     - a read-only root and a size-capped `noexec` tmpfs;
     - memory (= swap), CPU, PID and open-file limits;
     - bounded logs, `--pull never` and no restart;
     - no bind mounts, volumes, devices or Docker socket, and no host PID/IPC namespace.
2. **Untrusted builds.**
   - Target Dockerfiles are validated before building. Only allowlisted, digest-pinned base images
     are accepted. Remote `ADD`, `RUN --mount` (secret/ssh/cache/bind), `RUN --network` and
     `ONBUILD` are refused.
   - Builds run in BuildKit with `--network none`, `--pull=false` and `--no-cache`, from a
     SAFE-owned copy of the snapshot context (links skipped, modes normalised, 64 MiB cap).
   - Nothing from the target runs on the host.
3. **Verification before execution.** Static inspection of every container plus an active probe
   container on the internal network. The probe checks:
   - uid and effective capabilities;
   - a read-only root and absence of the Docker socket;
   - the cgroup memory and PID limits;
   - failing direct-IP egress, failing DNS egress and an unreachable `host.docker.internal`;
   - that the target answers internally.

   Any failure blocks the environment, tears it down and disables dynamic testing for that
   session (state `BLOCKED` with the reason).
4. **Ownership and cleanup.**
   - Objects carry `safe.owner=safe`, the environment id, the assessment, the session and an
     installation label.
   - Every object is written to the inventory *before* it is created.
   - Removal requires the labels to match, and absence is verified. Failures are reported with
     their ids (`cleanup_failed`). Objects of other projects are never touched.
5. **Native macOS.**
   - Native execution and exploit validation stay disabled: I3 (a disposable macOS VM) is
     required, and no VM capability is installed.
   - The `MACOS_NATIVE` environment class is refused at session start. Policy decisions still
     enforce the I0–I3 rules.
   - Read-only preflights report permissions and the session lock state, which give WAITING with
     the reason.

## Consequences

- This boundary is container isolation on a **shared Linux VM kernel**, not a separate VM per
  target. Kernel escapes are out of scope. The gateway container has outbound connectivity through
  the edge bridge, but runs only SAFE's configuration (residual risk R-44).
- Memory limits are now real (cgroup v2), unlike the scanner sandbox. Attribution of a target's
  processes is complete: removing the container ends them.
- Docker Desktop's own settings and other projects' resources are never changed. Images are never
  pulled. If the base image disappears, sessions are `BLOCKED` until the owner authorizes a pull.
- Measured cost per replica on the reference Mac:
  - provision 2.4 s (offline build, start, verification, baseline);
  - teardown 1.6 s;
  - about 10 MiB real memory across three containers (limits 256 MiB);
  - about 35 KB of extra image layers per service.
