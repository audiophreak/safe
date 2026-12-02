# Known limitations and open security concerns (M1)

Status as of 2026-12-01. Each item states what is true today; none is hidden behind a capability
claim. Items marked **[future]** are planned for a later milestone.

## Capability limitations

1. **No security analysis exists yet.** All analysis phases are simulated; outcomes are
   `COMPLETED_WITH_LIMITATIONS` with `security_verdict = NOT_ASSESSED`. Scanners M3, AI M4,
   standards M2, dynamic testing M5, reports/gates M7. **[future]**
2. **No real model provider.** Only the offline fake provider exists; billing rules are enforced
   in code but only exercised with synthetic configurations. Provider-side usage observation,
   ledgers and cancellation guarantees are M4 (LC-12). **[future]**
3. **Approvals** (`WAITING_FOR_APPROVAL`, `safe approve/reject`) exist in the state machine only;
   no M1 code path requests an approval. **[future: M4/M5]**
4. **Snapshots** contain committed content only; Git LFS objects are snapshotted as pointer files;
   submodules are recorded but not fetched; symlinks are recorded but not materialized.
5. **Temporary console page** (`/`) is an M1 monitoring aid, not the SAFE Console. **[future: M6]**
6. **CPU/memory watchdogs and macOS memory-pressure pausing** are designed (resource-management §2)
   but not implemented; only disk safeguards are. Sleep prevention (RES-02) is not implemented. **[future]**
7. **JSON Schema export** of the Pydantic models (ADR-0008, `schemas/`) is not generated yet. **[future: M2/M7]**
8. **JSONL mirror of the event log** in the evidence directory (lifecycle §5) is not implemented;
   the SQLite event log is the single source. **[future: M7]**
9. **No LaunchAgent**, `safe migrate`, `backup/restore`, `data purge`, `uninstall`. Migrations run
   automatically (with backup) when SAFE opens the database. **[future: M6/M9]**

10a. **Targets, testing policies and exploit-validation approvals** (requirements amendment
    2026-12-01: TGT, CAP, POL, APR, AIDYN) are **designed only**. M1 registers source repositories
    only, has no aggressiveness levels, no runtime testing and no approval requests; its manifest
    validator still accepts only loopback/private/test hosts. Schemas arrive in M2, operations in
    M3–M7, validation in M8. **[future]**

## Security limitations

10. **Same-user malware is out of scope.** Software running as your macOS user can read the state
    database (sessions, CSRF tokens), the CLI token file and evidence, connect to the loopback
    service and signal processes. Loopback binding and browser authorization are not a sandbox.
11. **Descendant tracking is best effort.** Descendants are recorded by ancestry scans every
    200 ms. A descendant that both leaves its worker's process group *and* is re-parented (its
    parent exits) between two scans is not attributable to SAFE and will not be terminated. SAFE
    never claims complete termination for processes it did not record; stop verifies only recorded
    processes.
12. **Identity validation** relies on kernel start times with microsecond (macOS) or clock-tick
    (Linux) resolution and on the boot session id. A PID reused within the same microsecond for
    the same user is theoretically indistinguishable (not considered practical).
13. **Filesystem races**: SAFE-controlled reads/writes walk directories with `O_NOFOLLOW` from a
    directory descriptor; registration-time checks of the *target repository* are re-validated
    (device/inode) before use but Git itself reads the live repository during snapshotting. A
    same-user attacker swapping objects inside `.git` during the snapshot is out of scope (10).
14. **Browser history**: the launch URL (with an already-consumed, short-lived token in its
    fragment) may remain in history if JavaScript is disabled; the token is single use and expires
    in 120 s. `safe open` passes the URL to `/usr/bin/open` as an argument, visible to same-user
    processes for that instant.
15. **No TLS on loopback** (deliberate; local-hosting §1). Cookies are therefore not `Secure`.
16. **Rate limiting** is per principal and in memory; it resets on service restart.
17. **Linux** paths (procfs, XDG state) are implemented and type-checked but were **not executed**
    in M1: hosted CI did not run (no push authorized). The CI workflow is defined for Ubuntu and
    macOS. **[pending: milestone CI run]**

## Process limitations

18. **AC-M1-10 is partially met**: ruff, mypy `--strict` and pytest are green locally; the CI
    workflow is defined but has not run (push not authorized in this assignment).
19. The M0 Fable probe (one `claude -p` call before metered usage was authorized) is recorded as a
    process deviation; whether it was billed could not be verified by SAFE.
