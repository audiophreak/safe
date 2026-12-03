# AC-M3-11 — Owner content review of the SAFE-authored baselines (copy-ready)

Purpose: AC-M3-11 stays **open** only for the owner's independent review of the 46 SAFE-authored
controls. M3 is conditionally accepted, and the engineering review is done
([safe-baselines-review.md](safe-baselines-review.md)). These baselines are SAFE's own. They are
not an Apple, OWASP or other official standard, and every catalog, coverage row and export labels
them `safe-authored`.

What is asked of the reviewer, for each control:

1. Is the requirement correct and worth having?
2. Is the level right (1 every distributed app, 2 standard assurance, 3 hardened)?
3. Is the verification method honest? Static, configuration, dynamic or manual.
4. Is the check scope honest? `full` may establish PASS; `partial` can only find violations or
   supporting evidence.

Record the outcome as one of:

- *accept as is*;
- *accept with listed changes*, in which case SAFE publishes 1.2.0 and re-pins the descriptor
  hashes;
- *reject the control*.

Source files:
- `src/safe_framework/standards/authored/safe-macos-native-baseline-1.1.0.yaml`
- `src/safe_framework/standards/authored/safe-shell-launchagent-baseline-1.1.0.yaml`

Changes already made in 1.1.0:
- SIGN-6 merged into IPC-1 (duplicate).
- LA-8 reworded, with its unsupported CWE relation removed.
- ENT-1, DATA-3, SH-9 and LA-1 verification methods corrected.
- `applies_when`, `procedure`, `evidence` and `check` added everywhere.


## safe-macos-native-baseline 1.1.0

| # | Control | Title | Level | Verification | SAFE check (scope) | CWE | Owner decision |
|---|---|---|---|---|---|---|---|
| 1 | SAFE-MAC-SIGN-1 | All bundled code is validly signed | 1 | configuration | `macos.codesign.verify` (full) | CWE-494 | ☐ accept ☐ change ☐ reject |
| 2 | SAFE-MAC-SIGN-2 | Distribution outside the Mac App Store is notarized | 1 | configuration | `macos.codesign.stapled_ticket` (partial) | — | ☐ accept ☐ change ☐ reject |
| 3 | SAFE-MAC-SIGN-3 | Hardened runtime is enabled | 1 | configuration | `macos.codesign.hardened_runtime` (full) | — | ☐ accept ☐ change ☐ reject |
| 4 | SAFE-MAC-SIGN-4 | Release builds are not debuggable | 2 | configuration | `macos.entitlements.debuggable` (full) | CWE-489 | ☐ accept ☐ change ☐ reject |
| 5 | SAFE-MAC-SIGN-5 | Hardened-runtime exceptions are justified | 2 | configuration | `macos.entitlements.runtime_exceptions` (partial) | CWE-427, CWE-829 | ☐ accept ☐ change ☐ reject |
| 6 | SAFE-MAC-ENT-1 | Entitlements are minimal | 1 | manual | `macos.entitlements.inventory` (partial) | CWE-250 | ☐ accept ☐ change ☐ reject |
| 7 | SAFE-MAC-ENT-2 | App Sandbox is used where the distribution model allows | 2 | configuration | `macos.entitlements.app_sandbox` (partial) | CWE-250 | ☐ accept ☐ change ☐ reject |
| 8 | SAFE-MAC-ENT-3 | Privacy-protected access is declared accurately | 1 | configuration | `macos.infoplist.purpose_strings` (partial) | — | ☐ accept ☐ change ☐ reject |
| 9 | SAFE-MAC-ENT-4 | Permissions are requested at the point of use and denial is handled | 2 | dynamic | none (NOT TESTED in M3) | — | ☐ accept ☐ change ☐ reject |
| 10 | SAFE-MAC-IPC-1 | IPC servers authenticate their clients by code signature | 1 | static | `semgrep.safe.macos.pid-based-client-check` (partial) | CWE-306, CWE-367, CWE-347 | ☐ accept ☐ change ☐ reject |
| 11 | SAFE-MAC-IPC-2 | Privileged helpers expose a minimal, validated interface | 1 | manual | none (NOT TESTED in M3) | CWE-250, CWE-78, CWE-88 | ☐ accept ☐ change ☐ reject |
| 12 | SAFE-MAC-IPC-3 | Deprecated privilege-escalation interfaces are not used | 2 | static | `semgrep.safe.macos.deprecated-privilege-api` (partial) | CWE-477 | ☐ accept ☐ change ☐ reject |
| 13 | SAFE-MAC-IPC-4 | URL scheme and document handlers treat input as untrusted | 2 | manual | `macos.infoplist.url_handlers` (partial) | CWE-939 | ☐ accept ☐ change ☐ reject |
| 14 | SAFE-MAC-DATA-1 | Secrets are kept in the Keychain | 1 | static | `semgrep.safe.macos.userdefaults-secret` (partial) | CWE-312, CWE-522 | ☐ accept ☐ change ☐ reject |
| 15 | SAFE-MAC-DATA-2 | No hard-coded secrets in the bundle | 1 | static | `gitleaks.detect` (partial) | CWE-798 | ☐ accept ☐ change ☐ reject |
| 16 | SAFE-MAC-DATA-3 | Application data has restrictive permissions | 1 | dynamic | none (NOT TESTED in M3) | CWE-276, CWE-732 | ☐ accept ☐ change ☐ reject |
| 17 | SAFE-MAC-DATA-4 | Temporary files are created securely | 2 | static | none (NOT TESTED in M3) | CWE-378, CWE-379, CWE-459 | ☐ accept ☐ change ☐ reject |
| 18 | SAFE-MAC-DATA-5 | File operations resist link and race attacks | 2 | manual | none (NOT TESTED in M3) | CWE-59, CWE-367 | ☐ accept ☐ change ☐ reject |
| 19 | SAFE-MAC-DATA-6 | Logs do not expose sensitive data | 2 | static | none (NOT TESTED in M3) | CWE-532 | ☐ accept ☐ change ☐ reject |
| 20 | SAFE-MAC-NET-1 | App Transport Security is not disabled globally | 1 | configuration | `macos.infoplist.ats` (full) | CWE-319 | ☐ accept ☐ change ☐ reject |
| 21 | SAFE-MAC-NET-2 | TLS certificate validation is not bypassed | 1 | static | `semgrep.safe.macos.trust-all-challenge` (partial) | CWE-295 | ☐ accept ☐ change ☐ reject |
| 22 | SAFE-MAC-NET-3 | Local listeners are bound and authenticated | 2 | dynamic | none (NOT TESTED in M3) | CWE-1327, CWE-306 | ☐ accept ☐ change ☐ reject |
| 23 | SAFE-MAC-CODE-1 | Updates are authenticated before installation | 1 | static | `macos.infoplist.update_feed` (partial) | CWE-494, CWE-347 | ☐ accept ☐ change ☐ reject |
| 24 | SAFE-MAC-CODE-2 | Code is loaded only from protected locations | 1 | configuration | `macos.entitlements.runtime_exceptions` (partial) | CWE-426, CWE-427, CWE-829 | ☐ accept ☐ change ☐ reject |
| 25 | SAFE-MAC-CODE-3 | Third-party components are inventoried and maintained | 2 | configuration | `osv.scan` (partial) | CWE-1104 | ☐ accept ☐ change ☐ reject |
| 26 | SAFE-MAC-PROC-1 | Subprocesses are started without a shell | 1 | static | `semgrep.safe.macos.shell-subprocess` (partial) | CWE-78, CWE-88 | ☐ accept ☐ change ☐ reject |
| 27 | SAFE-MAC-PROC-2 | Executables are invoked by absolute path with a controlled environment | 2 | manual | none (NOT TESTED in M3) | CWE-426, CWE-427 | ☐ accept ☐ change ☐ reject |
| 28 | SAFE-MAC-PROC-3 | Privileged operations are reviewed for least privilege | 3 | manual | none (NOT TESTED in M3) | CWE-250 | ☐ accept ☐ change ☐ reject |

28 controls.

## safe-shell-launchagent-baseline 1.1.0

| # | Control | Title | Level | Verification | SAFE check (scope) | CWE | Owner decision |
|---|---|---|---|---|---|---|---|
| 29 | SAFE-SH-1 | Explicit interpreter and fail-fast error handling | 1 | static | `safe.shell.strict_mode` (partial) | CWE-252 | ☐ accept ☐ change ☐ reject |
| 30 | SAFE-SH-2 | Variable expansions are quoted | 1 | static | `shellcheck.quoting` (partial) | CWE-78, CWE-88 | ☐ accept ☐ change ☐ reject |
| 31 | SAFE-SH-3 | No dynamic command construction | 1 | static | `semgrep.safe.shell.eval-variable` (partial) | CWE-78, CWE-95 | ☐ accept ☐ change ☐ reject |
| 32 | SAFE-SH-4 | Temporary files are created securely and cleaned up | 1 | static | `semgrep.safe.shell.fixed-tmp-path` (partial) | CWE-378, CWE-379, CWE-459 | ☐ accept ☐ change ☐ reject |
| 33 | SAFE-SH-5 | Secrets stay off command lines and out of scripts | 1 | static | `gitleaks.detect` (partial) | CWE-798, CWE-214 | ☐ accept ☐ change ☐ reject |
| 34 | SAFE-SH-6 | Commands do not depend on the caller's search path | 2 | manual | none (NOT TESTED in M3) | CWE-426, CWE-427 | ☐ accept ☐ change ☐ reject |
| 35 | SAFE-SH-7 | Destructive operations validate their targets | 2 | static | `semgrep.safe.shell.unguarded-recursive-delete` (partial) | CWE-73, CWE-59 | ☐ accept ☐ change ☐ reject |
| 36 | SAFE-SH-8 | Static analysis passes without unexplained suppressions | 2 | static | `safe.shell.suppressions` (partial) | — | ☐ accept ☐ change ☐ reject |
| 37 | SAFE-SH-9 | Script files cannot be modified by other users | 2 | dynamic | none (NOT TESTED in M3) | CWE-732, CWE-276 | ☐ accept ☐ change ☐ reject |
| 38 | SAFE-LA-1 | Job definitions are protected | 1 | dynamic | none (NOT TESTED in M3) | CWE-732 | ☐ accept ☐ change ☐ reject |
| 39 | SAFE-LA-2 | Jobs run a protected program by absolute path without a shell | 1 | configuration | `safe.launchd.program` (partial) | CWE-426, CWE-78, CWE-732 | ☐ accept ☐ change ☐ reject |
| 40 | SAFE-LA-3 | Jobs run with least privilege | 1 | configuration | `safe.launchd.privilege` (partial) | CWE-250 | ☐ accept ☐ change ☐ reject |
| 41 | SAFE-LA-4 | Job output is written to protected locations without secrets | 2 | configuration | `safe.launchd.output_paths` (partial) | CWE-532, CWE-276 | ☐ accept ☐ change ☐ reject |
| 42 | SAFE-LA-5 | Job environment carries no secrets or loader overrides | 2 | configuration | `safe.launchd.environment` (partial) | CWE-526, CWE-427 | ☐ accept ☐ change ☐ reject |
| 43 | SAFE-LA-6 | Restart behaviour is bounded | 2 | configuration | `safe.launchd.restart` (partial) | CWE-770 | ☐ accept ☐ change ☐ reject |
| 44 | SAFE-LA-7 | Trigger paths cannot be controlled by less-privileged users | 2 | configuration | `safe.launchd.trigger_paths` (partial) | CWE-732 | ☐ accept ☐ change ☐ reject |
| 45 | SAFE-LA-8 | No orphaned jobs survive uninstallation | 2 | manual | `safe.launchd.label` (partial) | — | ☐ accept ☐ change ☐ reject |
| 46 | SAFE-LA-9 | Installed jobs match their reviewed definition | 3 | dynamic | none (NOT TESTED in M3) | — | ☐ accept ☐ change ☐ reject |

18 controls.

**Total: 46 controls.**

## Reply template

```text
AC-M3-11 owner review — SAFE baselines 1.1.0
Reviewer: <name>          Date: <date>
Overall: accept as is | accept with changes | reject
Changes (control id → change):
  - ...
Controls rejected (control id → reason):
  - ...
```
