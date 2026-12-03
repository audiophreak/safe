# ADR-0029: One canonical report document, five renderers and explicit evidence classes

- **Status:** Accepted for M7
- **Date:** 2026-12-03
- **Relates to:** ADR-0023 (no model substitution), ADR-0025 (dynamic evidence rules), ADR-0026 (console CSP)

## Context

M7 requires reports in JSON, SARIF 2.1.0, Markdown, HTML and CSV. Those reports must:

- agree with each other;
- keep suspected findings, model-corroborated hypotheses, source-supported findings, runtime-confirmed
  findings and verified controls apart;
- never present model agreement as verification;
- state coverage with explicit denominators;
- stay safe when they carry hostile content.

## Decision

1. **One read model, one document.**
   - `reporting/collect.py` unifies static, AI and runtime findings under stable references:
     `static:<fingerprint>`, `ai:<stable id>` and `runtime:<stable id>`.
   - `reporting/build.py` builds the canonical document `safe-report/1`, validated against
     `reporting/schema.py`.
   - Every format renders that document, so the formats cannot disagree.
2. **Evidence classes are mapped from engine-assigned statuses, never from model output.** In order of
   strength:
   - `runtime_confirmed`;
   - `source_confirmed` (SAFE deterministic check);
   - `source_supported` (a model claim plus an overlapping deterministic scanner finding);
   - `model_corroborated` (model agreement only);
   - `suspected`;
   - `refuted` (kept, never counted).

   Unknown statuses map to `refuted`, so they never count.
3. **Coverage.** Coverage comes from the pinned catalogs' coverage matrices, each with its denominator
   ("selected minus NOT APPLICABLE"). Synthetic test catalogs are shown but never count as verification.
4. **Rendering security.**
   - HTML: everything is escaped; no scripts, external resources or forms; a CSP meta tag allows only the
     hashed stylesheet.
   - Markdown: all punctuation and `& < >` are escaped and newlines are flattened, so no links, images or
     HTML can form.
   - CSV: formula-leading cells get an apostrophe.
   - SARIF: paths are percent-encoded under `SRCROOT`.
   - Secret-shaped strings are redacted in every profile.
5. **Profiles.**
   - `private` (default, local) keeps local paths and descriptions.
   - `shareable` pseudonymises target names, removes paths, descriptions, notes and justifications, and
     redacts local identifiers and owner-supplied terms.
6. **Exports.**
   - Written only locally: below the assessment's private directory (0700/0600, contained writes), or
     into an owner-chosen empty directory.
   - Each export carries a manifest of SHA-256 hashes, the report content hash and the audit-chain head.
   - SARIF is validated against the official 2.1.0 schema whenever SAFE's toolchain provides it; the
     manifest records "not performed" otherwise.
   - Nothing is ever uploaded.
7. **PDF is not produced.** It would need a substantial new dependency, and HTML prints adequately.

## Consequences

- AC-M7-03/04/07/08 are testable on synthetic data.
- A downstream SARIF consumer sees `kind: fail` only for established classes; everything else is
  `review` or `notApplicable`.
- Operator false-positive decisions become SARIF suppressions. Risk acceptances are deliberately not
  suppressions, because an acceptance never erases a finding.
