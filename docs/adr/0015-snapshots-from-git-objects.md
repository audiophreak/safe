# ADR-0015: Target snapshots built from the Git object database

- **Status:** Accepted (M1)
- **Date:** 2026-12-01

## Context

M0 proposed `git archive <commit>` extraction. `git archive` processes repository attributes
(`export-subst`, `export-ignore`) and content conversion, and conversion can involve filter drivers
configured for the repository — behaviour influenced by the target. A target is untrusted data
(threat model T7/T8), so SAFE avoids every Git code path that converts content.

## Decision

Snapshots are read straight from the object database: `git ls-tree -r -z -l` lists entries and
`git cat-file --batch` streams raw blob content (no filters, no attributes, no checkout, no
working-tree state). Git runs with an allowlisted environment (`GIT_CONFIG_NOSYSTEM`,
`GIT_CONFIG_GLOBAL=/dev/null`, no prompts, no optional locks) and `-c core.fsmonitor=false
-c core.hooksPath=/dev/null -c protocol.allow=never`.

Files are written with `O_EXCL | O_NOFOLLOW` relative to directory descriptors below a fresh
private directory, then made read-only. **Symlinks are recorded in the manifest, never created**;
submodules are recorded, not fetched; unsafe names (`..`, absolute, `.git` components) and
case-insensitive collisions are recorded as skipped. The snapshot hash covers a canonical manifest;
resume re-verifies every file and rejects extra files.

## Consequences

- Byte-exact committed content; uncommitted changes are never included in M1.
- Git LFS pointers are snapshotted as pointer files (content not fetched) — documented limitation.
