# ADR-0020: Contain scanner execution with a per-job macOS Seatbelt profile

- **Status:** Accepted for M3 (pending the owner's M3 gate review)
- **Date:** 2026-12-02

## Context

M1 process supervision bounds time and processes. It is not isolation. Real scanners read
untrusted target content, and several honour configuration files, suppression comments, plug-ins
or hooks that a target can supply. Some would execute helpers (Semgrep's engine runs `uname`), and
a compromised or misbehaving tool could try to read user files or use the network. The owner
required containment before any real scanner runs, with no sudo and no global changes.

## Decision

Every scanner job runs as `sandbox-exec -f <generated profile> <pinned tool> …`, started by a SAFE
worker that is itself supervised by the M1 runner.

| Boundary | Rule |
|---|---|
| Default | `(deny default)` plus Apple's `system.sb` baseline |
| Exec | only the pinned tool's installation tree, the recorded interpreter (Python tools), and individually named system binaries a job needs (`/usr/bin/uname` for Semgrep, `/usr/bin/codesign` for native checks) |
| Read | snapshot, rules or databases, the interpreter and its resolved linked libraries, the job directories, the public CA bundle (Semgrep only), the listing of the snapshot's ancestor directories (walkers) |
| Write | the job's `out/` and `scratch/` directories only (the snapshot is read-only and hash-verified before and after) |
| Network | `(deny network*)`: no connections and no DNS |
| Resources | RLIMIT_CPU, RLIMIT_FSIZE, RLIMIT_NOFILE, no core dumps, an output-directory cap, and wall-clock timeout plus cancellation through the runner (validated identity, process-group signals) |
| Escapes | a random `SAFE_JOB_TOKEN` in the tool's environment; after the tool exits, same-user processes carrying the token are killed and reported, and the run becomes a tool error |
| Target configuration | ignored by flags, or removed from the scan input (Gitleaks scans a hard-linked view without the root `.gitleaksignore`); `HOME`/`XDG_*` point at scratch |

If Seatbelt is unavailable (not macOS, or `sandbox-exec` missing), scanners do not run and report
`containment_unavailable`.

## Consequences

- Proven by tests:
  - Denied: snapshot writes, reads outside the allowlist, TCP, DNS, shell exec, target-script exec.
  - Enforced: the file-size, CPU and wall-time limits.
  - Detected and killed: escaped daemons.
  - A stop during a real scan leaves no assessment process.
- **Residual limitations:**
  - `sandbox-exec` is deprecated by Apple although still supported. A future macOS could remove
    it; the fallback is then to disable scanners, not to run them unconfined.
  - File metadata (`stat`) is readable outside the allowlist.
  - Memory use is not capped.
  - A tool can read the listing (names only) of the snapshot's ancestor directories.
  - A process that clears its environment and detaches within one sweep interval escapes the sweep.
  - Kernel or sandbox vulnerabilities are out of scope.
- **Alternatives rejected:**
  - A VM per scan: too costly for R0/R1 static work, contrary to ISO-02.
  - Containers: would need Docker and Linux tool builds.
  - A dedicated user account: needs sudo.
