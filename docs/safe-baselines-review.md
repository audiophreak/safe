# Review of the SAFE-authored baselines (AC-M3-11; 2026-12-02)

Scope: all 47 controls of `safe-macos-native-baseline` 1.0.0 (29) and
`safe-shell-launchagent-baseline` 1.0.0 (18). Result: version 1.1.0 of both, with 46 controls
(28 + 18). These are SAFE's own baselines. They are **not** Apple, OWASP or any other
certification or official standard, and every catalog, coverage row and export labels them
`safe-authored`.

## What was checked for each control

1. **References.** CWE relations were validated against the official MITRE CWE 5.0 catalog by a
   test (`test_safe_authored_cwe_references_exist_in_official_cwe`): each must be an existing,
   non-deprecated weakness that MITRE does not mark Prohibited. In 1.0.0, CWE-377 was deprecated;
   it was replaced by CWE-378/379/459 in an earlier commit.
2. **Applicability.** New `applies_when` field: when the control is relevant.
3. **Verification procedure.** New `procedure` field: how it is verified, and by which method
   (static, configuration, dynamic or manual).
4. **Evidence requirement.** New `evidence` field.
5. **Check mapping.** New `check` field (`id`, `scope: full|partial`), naming the M3 check that
   verifies the control. Only 4 checks fully decide their control:
   - code-signature verification
   - hardened-runtime flag
   - debugging entitlements
   - global App Transport Security

   Every other check is partial: it can find violations, but never establishes PASS.

## Changes in 1.1.0

| Control | Change | Reason |
|---|---|---|
| SAFE-MAC-SIGN-6 | Merged into SAFE-MAC-IPC-1 | Duplicate: both required validating the peer's code signature. IPC-1 now states the audit-token check and the team-identifier pin together |
| SAFE-MAC-ENT-1 | verification `configuration` → `manual` | Whether an entitlement is *needed* cannot be decided from the binary. The check only inventories entitlements (partial) |
| SAFE-MAC-DATA-3 | `configuration` → `dynamic` | Concerns files created at run time |
| SAFE-SH-9, SAFE-LA-1 | `configuration` → `dynamic` | Ownership and modes exist only on an installed system; Git snapshots carry only the executable bit |
| SAFE-LA-8 | Reworded; CWE relation removed | "Label matches the file name" is a launchd convention, not a security requirement. The security requirement is that no orphaned job survives uninstallation. The previous CWE-1104 relation was unsupported |
| All | `applies_when`, `procedure`, `evidence`, `check` added | Required by the review |

## Result per verification method (1.1.0)

| Baseline | Controls | With an M3 check | Full-scope checks | No M3 check (stays NOT TESTED, with its reason) |
|---|---|---|---|---|
| Native macOS | 28 | 19 | 4 | 9 (manual review, or dynamic in M5) |
| Shell and launchd | 18 | 14 | 0 | 4 (manual review, or installed-system inspection in M5) |

## Still open

The owner's content review is part of AC-M3-11 and is requested at the M3 gate. The engineering
review above does not replace it.
