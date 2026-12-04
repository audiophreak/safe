# ADR-0034: Versioned SAFE-authored baselines with an archive of historical descriptors

- **Status:** Accepted for M8
- **Date:** 2026-12-03
- **Relates to:** ADR-0014 (catalog store), AC-M3-11

## Context

The independent AC-M3-11 review asked for content changes to both SAFE-authored baselines. Historical
assessments pin catalog versions, and their coverage must stay reproducible. The descriptor registry allows one
current version per catalog.

## Decision

- Changes produce a **new version** (1.2.0). 1.1.0 is never edited.
- The 1.1.0 catalog files stay in the package (`standards/authored/`).
- The 1.1.0 descriptors move to `standards/descriptors/archive/`.
- `archived_descriptor(catalog_id, version)` lets tests and tooling re-verify historical versions.
- The registry's "current" version is 1.2.0. Imports and pins of 1.1.0 already in a SAFE home are untouched.
- The change matrix (`docs/ac-m3-11-change-matrix.md`) records every changed control, the downgrades of
  `full` checks to `partial`, and the three new controls.
- References are authoritative documentation checked on 2026-12-03.
- No certification by Apple, OWASP or anyone else is claimed.

## Consequences

`test_archived_1_1_0_catalogs_remain_reproducible` proves the old descriptors still verify against their
files. Assessments created before M8 keep their 1.1.0 coverage. New assessments pin 1.2.0.

## Update 2026-12-04 (1.2.1)

The final content review produced 1.2.1 (process-identity clarifications, wording only). 1.2.0 descriptors moved to
the archive exactly as 1.1.0 did. `test_archived_catalogs_remain_reproducible` re-verifies 1.1.0 and 1.2.0.
