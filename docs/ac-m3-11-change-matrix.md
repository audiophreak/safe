# AC-M3-11: change matrix for the SAFE-authored baselines (1.1.0 → 1.2.0)

- **Review result:** the independent review of both SAFE-authored catalogs (46 controls) recommended
  **ACCEPT WITH CHANGES**. Version 1.2.0 implements every requested change.
- **1.1.0 is preserved unchanged.** Its files ship in the package, and its descriptors sit in
  `standards/descriptors/archive/`, re-verified by `test_archived_1_1_0_catalogs_remain_reproducible`.
- **Authority:** these are SAFE-authored baselines. They are not Apple, OWASP or any other certification.
- **References:** every listed reference was checked to resolve on 2026-12-03, and Apple documentation was
  checked through its documentation JSON. Key statements (`cs.debugger`, library validation, `get-task-allow`,
  notarization, hardened runtime) were read against Apple's text.

| Control | Review finding | Change in 1.2.0 | Check scope |
|---|---|---|---|
| SAFE-MAC-SIGN-1 | Trusted third-party signing identities | Components may be signed by the distributor or by an *explicitly trusted* third-party identity (team ID and justification recorded) | full → **partial** (signature validity cannot establish trust decisions) |
| SAFE-MAC-SIGN-2 | Notarization, stapling, artifact types and distribution methods | Developer ID distribution needs notarization; stapling for bundles, disk images and pkg files; unstaplable tools and ZIP files rely on online lookup; Mac App Store out of scope | partial |
| SAFE-MAC-SIGN-3 | Hardened-runtime applicability | Executables only (main, helpers, XPC, login items); libraries run under their host's runtime. The check now inspects Mach-O `filetype` (MH_EXECUTE) | full (now accurate) |
| SAFE-MAC-SIGN-4 | Debugger entitlements by effect | `get-task-allow` (others may attach) fails the control; `cs.debugger` (this app may debug others) is a separate observation; injection exceptions belong to SIGN-5 | full (exactly `get-task-allow`) |
| SAFE-MAC-ENT-3 | Purpose strings per platform requirement | Every protected resource used has its required purpose string (camera, microphone, Apple Events, location, contacts, calendars, photos, Bluetooth, local network) and, when sandboxed, its entitlement; unused strings removed | partial |
| SAFE-MAC-IPC-1 | Per-operation authorization | Authenticate clients by code signature or audit token **and** authorize every operation | partial |
| SAFE-MAC-DATA-1 | Alternative credential storage | The Keychain, or a justified and documented equivalent (e.g. encrypted with a Keychain or Secure Enclave key) | partial |
| SAFE-MAC-DATA-3/5 | ACLs, writable ancestors, hard links, races | ACLs and every ancestor directory; no-follow, exclusive and descriptor-relative operations; link-count and identity checks; CWE-59/367/732/276 | none (dynamic / manual) |
| SAFE-MAC-NET-1 | Global ATS alone must not give PASS | Every ATS exception justified; networking outside ATS enforces equivalent security | full → **partial** |
| SAFE-MAC-NET-2 | Private CAs versus bypasses | Explicit private CA or pinned key with full trust evaluation is acceptable; accept-all, ignored host names and disabled evaluation are not | partial |
| SAFE-MAC-CODE-2 | Authorized plug-in architectures | Plug-ins from protected locations whose signature is validated against an explicit requirement before loading | partial |
| SAFE-MAC-PROC-3 | Elevate privileged least privilege | **Level 3 → 1**; minimal operations, input validation, per-request authorization, no generic execution | none (manual) |
| SAFE-MAC-PROC-4 *(new)* | Process identity / PID reuse | Stable identity (audit token, code signature, or PID plus start time); never a bare PID | partial (PID-based client check) |
| SAFE-MAC-PROC-5 *(new)* | Ownership, termination, recovery | Signal only owned processes with validated identity; no kill-by-name; reap children; recover after restart | none (manual) |
| SAFE-SH-1 | Actual error handling | Strict mode is supporting evidence only; verify handling of critical failures, including contexts where `set -e` does not apply | partial |
| SAFE-SH-2 | Intentional expansion | Unquoted expansion allowed only when intended and documented (e.g. `"${args[@]}"`, deliberate globs) | partial |
| SAFE-SH-7 | Canonical containment, race resistance | Canonical target inside an expected root; refuse empty, root or home targets; no-follow, private or descriptor-relative deletion | partial |
| SAFE-SH-9, SAFE-LA-1 | ACLs and writable parents | Owner, mode, ACLs and every ancestor directory | none (dynamic) |
| SAFE-LA-2 | Program and ProgramArguments | `Program` is the executable when present, else `ProgramArguments[0]`; `ProgramArguments` is always argv. **Check fixed:** detects `-c` at any position and in combined flags (`-lc`), and fails a job with no program | partial |
| SAFE-LA-6 | Throttling versus bounded restart | `ThrottleInterval` only spaces respawns; crash loops are bounded by `KeepAlive` conditions or the program | partial |
| SAFE-SH-10 *(new)* | Termination safety in scripts | Terminate only owned processes with validated identity; never by name or an unvalidated PID file | none (static review) |

## Totals

| | 1.1.0 | 1.2.0 |
|---|---|---|
| macOS controls | 28 | **30** |
| Shell/launchd controls | 18 | **19** |
| Total controls | 46 | **49** |
| `full` checks | 4 | **2** (SIGN-3, SIGN-4) |
| Controls without a check | 13 | 15 |
| Controls with authoritative documentation references | — | ≥ 25 |

## For final independent acceptance

Confirm:
- the wording of each changed control;
- the two downgrades to `partial`;
- the three new controls;
- the LA-2 and SIGN-3 check corrections (tests: `tests/test_m8_baselines.py`).
