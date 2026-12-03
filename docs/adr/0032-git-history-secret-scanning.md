# ADR-0032: Git-history secret scanning without executing target-controlled content

- **Status:** Accepted for M7
- **Date:** 2026-12-03
- **Relates to:** ADR-0011 (snapshots), M3 scanner containment

## Context

Secrets removed from the current tree remain in history. M3 kept Git-history scanning as an explicit
requirement. Running `gitleaks git` on a target repository would make Git honour that repository's
configuration and attributes during `git log -p`: external diff, textconv, pager, fsmonitor.

## Decision

1. **SAFE builds a history view itself** (`engine/snapshot.py: create_history_view`), using only
   object-database plumbing with system and global configuration, hooks, fsmonitor, protocols and replace
   objects disabled:
   - `git rev-list --objects <pinned commit>`;
   - `git cat-file --batch-check`;
   - `git cat-file --batch`.

   No checkout, diff, textconv or filter runs.
2. **Contents and limits.**
   - Only blobs reachable from the pinned commit that are not in the current tree are staged, as
     `history/blobs/<id>`.
   - A manifest maps each blob to its historical paths.
   - The view is limited (256 MiB, 200,000 blobs, the per-file limit), charged to the assessment quota and
     made read-only.
   - Truncation is reported as `partial`, never as clean.
3. **Scanning.** The `gitleaks-history` adapter scans a hard-linked copy of the view in `dir` mode inside
   the existing scanner sandbox. Findings are reported as `history:<path>@<blob>`, redacted.
4. **Ordering.** The secrets phase runs its units one at a time in static mode. The current-tree gitleaks
   view hard-links snapshot files, and a concurrent unit's snapshot verification correctly refuses
   multiply-linked files.

## Consequences

- Covered for repository targets when the secrets discipline is selected. Artifact and image targets
  report NOT TESTED.
- A hostile-repository test (malicious fsmonitor, hooks, external diff, textconv, clean/smudge filters,
  pager, attributes) proves nothing executes.
