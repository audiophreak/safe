# Native macOS and local process assessment profile (P0)

Status: M0 design. This profile is a **SAFE-authored control set**. It cites Apple Platform
Security, Apple developer documentation, CWE, and — only where genuinely applicable — OWASP ASVS
5.0.0 and adapted MASVS v2.1.0 controls. It is not, and is never reported as, ASVS or MASVS
conformance for a macOS application.

## 1. Profile composition

| Profile ID | Covers | Priority |
|---|---|---|
| `macos-app` | App bundles, menu-bar apps, SwiftUI/AppKit, Info.plist, signing, entitlements, sandbox, hardened runtime, notarization, updates | P0 |
| `swift-objc` | Swift/ObjC source patterns, unsafe APIs, process execution, file APIs, deserialization | P0 |
| `local-process` | CLIs/helpers/hooks, process lifecycle, PIDs, signals, IPC, sockets, files, races | P0 |
| `macos-launchd` | LaunchAgents/Daemons, plist config, KeepAlive, program paths, permissions | **P0 (promoted from P1)** |
| `shell` | Install/build/release scripts | **P0 (promoted from P1)** |
| `supply-chain` | Dependencies, SBOM, CI workflows, release integrity, provenance | P0 |

Promotion rationale: Claude Status ships a per-user LaunchAgent service (`claude-power-guard`)
and shell installers/updaters, verified by read-only discovery.

### Isolation levels (amendment 2026-12-01)

Native macOS runtime targets record an isolation level: **I0** owner session, **I1** sandboxed
HOME, **I2** separate macOS user account, **I3** disposable macOS virtual machine. Process
supervision and separate test processes (I0/I1) are not security isolation; policy ceilings are
I0/I1 ≤ P2, I2 ≤ P3, I3 ≤ P5, and exploit validation requires I3
([targets-and-testing-policies.md](targets-and-testing-policies.md) §2.5).

## 2. Control areas and verification methods

| Area | Example checks | Method | Primary references |
|---|---|---|---|
| Trust boundaries | Enumerate inputs: hook stdin JSON, settings files, session store, CLI args, env, launchd | AI threat model + source map | STRIDE; CWE-20 |
| Process discovery & ownership | PID + start-time identity; no name-based kill; PID reuse handling | Source review + `proc-observe` dynamic test | CWE-367, CWE-283 |
| Process lifecycle / child handling | Zombies, orphan children, signal handling, bounded waits | Dynamic: kill/restart scenarios in sandbox | CWE-404 |
| IPC & sockets | Socket paths/permissions, XPC service validation, Mach services | `ipc-observe`, source review | CWE-276, CWE-923 |
| Filesystem permissions | Directory/file modes of state dirs, umask, ownership checks | `fs-observe` on test install in isolated HOME | CWE-276, CWE-732 |
| Temp files | Predictable names, `mkstemp`, cleanup | Semgrep rules + review | CWE-377, CWE-379 |
| Symlink/hard-link handling | `O_NOFOLLOW`, `lstat` before use, writes into attacker-controllable dirs | Dynamic link-swap probes in sandbox; review | CWE-59, CWE-61 |
| Race conditions | TOCTOU on files, lock usage (`flock`), concurrent hook invocations | Concurrency harness in sandbox | CWE-362, CWE-367 |
| Atomic file operations | temp + `rename(2)`, fsync policy, partial-write recovery | Review + fault injection | CWE-459 |
| Untrusted status/event data | JSON parsing limits, size bounds, schema validation, unknown fields | Fuzz the parser via the CLI entry (synthetic events) | CWE-20, CWE-400 |
| Command execution | `Process` with argument arrays, no shell interpolation, PATH hijack, executing input-derived data | Semgrep + review + dynamic | CWE-78, CWE-426, CWE-427 |
| Local privilege boundaries | No root, no setuid, no authorization services misuse | Static inspection | CWE-250 |
| App Sandbox | Presence/absence and justification; entitlement minimality | `codesign -d --entitlements :-` | Apple Platform Security (App Sandbox) |
| Entitlements | No `get-task-allow` in release, no `disable-library-validation`, no `allow-dyld-environment-variables`, no `allow-unsigned-executable-memory` without need | codesign inspection | Apple Hardened Runtime docs |
| Hardened Runtime | `flags=0x10000(runtime)` on all code | `codesign -dv` | Apple docs |
| Code signing | Identity (ad-hoc vs Developer ID), nested code signed, `--strict --deep` verification | codesign | Apple Platform Security |
| Notarization & distribution | Notarized/stapled status; Gatekeeper assessment; checksum + provenance attestations | `spctl -a -vv`, `stapler validate`, `gh attestation verify` (optional network) | SLSA v1.2; Apple |
| LaunchAgents | Absolute program path in user-writable location? `KeepAlive` loops, `ProgramArguments` injection, plist perms | plist parse + `launchctl print` (read only) | CWE-426, CWE-732 |
| Dependencies | SwiftPM resolved deps (none in Claude Status — verify), npm/pip where present | OSV-Scanner, Syft | SSDF PW.4 |
| Credential/session exposure | Logs/telemetry containing session IDs, prompts, paths; diagnostic report sanitization | Semgrep + dynamic log capture | CWE-532, CWE-200 |
| Logging & telemetry | Network calls absent/declared; log contents | `proc-observe` sockets, source review | CWE-532 |
| Availability | Unbounded growth (session files), CPU wakeups, watchdogs | Dynamic soak in sandbox HOME | CWE-400, CWE-770 |
| Failure & recovery | Corrupt state files, missing dirs, crash restarts | Fault injection in sandbox | CWE-755 |
| Settings-file editing | Integrity and concurrency of edits to a shared config file; backups | Review + fixture-based concurrency tests (never the real file) | CWE-362, CWE-367 |

## 3. Claude Status assessment plan (M10 — design only)

Verified architecture inputs: see [requirements.md](requirements.md) §2.

| Rule | Design |
|---|---|
| Target source | Snapshot of a specific commit/tag of the Claude Status repository |
| No modification | The live repository, installed app, LaunchAgent and `~/.claude/settings.json` are never touched |
| Isolated test build | Build from snapshot in `~/SecurityAssessments/<id>/runtime/`, with a **sandboxed HOME** (the project already supports isolated-home testing; `LaunchAgent` code writes plists without loading launchd for isolated homes) |
| Hook testing | Feed synthetic hook JSON to the test-built `claude-status-hook` with the sandboxed HOME; never register hooks in the owner's real settings |
| Power Guard testing | Run the test-built daemon in the foreground under a sandboxed HOME without `launchctl` registration; inspect assertions it creates with `pmset -g assertions` (read-only); release on cleanup; never stop the owner's installed Power Guard |
| Non-interference | No signals to the owner's `claude`, Claude Desktop, Claude Status or Power Guard processes; process actions limited to SAFE-owned process groups |
| GUI | Menu bar UI checks via the app's own `--render-snapshots`/layout check facilities (structured, deterministic) before any accessibility automation |
| Model | Owner-selected high-reasoning model (preference: Claude Fable 5.2), subject to spend authorization (D3) |

## 4. Applicable external requirements (indicative, finalized at M2/M10)

- CWE: 20, 22, 59, 61, 78, 200, 250, 276, 362, 367, 377, 400, 404, 426, 427, 459, 532, 732, 755, 770.
- ASVS 5.0.0: only chapters relevant to local data handling, configuration, logging and file
  handling are mapped, each with a recorded applicability justification.
- MASVS v2.1.0: MASVS-STORAGE, MASVS-CODE, MASVS-RESILIENCE (adapted, labelled "adapted").
- SSDF v1.1 PS/PW practices and SLSA v1.2 Build track for release integrity.
