# Reports and exports (M7)

Design: [ADR-0029](adr/0029-reporting-model-and-evidence-classes.md). Release decisions:
[release-governance.md](release-governance.md).

## Producing reports

```bash
safe report asm_… [--format all|json,sarif,md,html,csv] [--profile private|shareable] [--out NEW_EMPTY_DIR] [--redact TERM]…
safe verify asm_…        # re-hash evidence, recorded exports and the governance audit chain
```

In the console, the **Reports & release** page offers the release decision and its reasons, per-format
downloads (private or shareable), *Save export with manifest*, *Verify integrity* and decision recording.

- **Where reports go.** Exports are written only locally. The default location is
  `<evidence dir>/asm_<id>/reports/<UTC>-<profile>-<id>/` (0700/0600). Alternatively they go into a new or
  empty directory the owner names. SAFE never uploads a report.
- **Console downloads** are generated on request and are not stored. They are served as attachments with
  `Content-Security-Policy: sandbox; …` and `nosniff`, so a report never renders in the console's origin.

## Formats

All formats render one canonical document (`safe-report/1`), so they cannot disagree.

| File | Content |
|---|---|
| `report.json` | The canonical document, validated against `safe-report/1` (`reporting/schema.py`) before writing |
| `report.sarif` | SARIF 2.1.0, validated against the official schema when SAFE's toolchain provides it (the manifest says so). `kind` follows the evidence class: `fail` for established findings, `review` for unverified ones, `notApplicable` for refuted ones. False positives become suppressions; risk acceptances do not |
| `report.md` | Markdown; every value is escaped (no links, images, HTML or line structure can be injected) |
| `report.html` | Self-contained HTML; everything escaped; no scripts, forms or external resources; CSP meta tag allowing only its hashed stylesheet |
| `findings.csv` | One row per finding; formula-leading cells (`= + - @`, tab, CR, also after whitespace) get an apostrophe |
| `manifest.json` | SHA-256 of every file, report content hash, audit-chain head, schema-validation results |

PDF is not produced (it would need a substantial new dependency). Printing the HTML report is the
supported route.

## Contents of every report

The report contains:

- an executive summary and the release decision;
- the scope, with exact target identities (target id, kind, identity hash, snapshot commit and SHA-256,
  role and group);
- the methodology and testing policies;
- the scanners, with tool versions and hashes;
- the models (provider, requested and effective model; model output is untrusted);
- the standards, with versions and pinned hashes;
- the authorization manifests (scope, ceilings, P5 rules) and the approval history;
- the findings with their evidence references, CWE/CVE/CVSS (CVSS only from publisher vectors) and
  production applicability;
- verification coverage with explicit denominators;
- verified, failed and untested controls;
- prioritized remediation recommendations and remediation tracking;
- risk acceptances and residual risks;
- the limitations, which always include the statement that a completed workflow is not comprehensive
  assurance;
- reproducibility data (snapshot, config, manifest and catalog hashes, policy hash, gate-inputs hash, tool
  pins);
- the governance audit entries, with the chain head.

## Evidence classes

| Class | Meaning | Can block release? |
|---|---|---|
| runtime_confirmed | SAFE reproduced it against a replica under an approved action | yes (established) |
| source_confirmed | A SAFE deterministic check confirmed it in the snapshot | yes (established) |
| source_supported | A model claim whose verified citation overlaps a deterministic scanner finding | no; withholds an unqualified GO (critical: INSUFFICIENT EVIDENCE) |
| model_corroborated | Another model agreed. **Model agreement is not verification** | no; as above |
| suspected | Scanner observation, uncorroborated model claim or unconfirmed runtime observation | no; as above |
| refuted | Runtime refuted, challenge rejected or invalid evidence | never counted |

## Profiles

- **private** (default). Full detail for the owner, kept local. Secret-shaped strings are redacted in every
  profile.
- **shareable** (explicit).
  - Target names become `target-1`.
  - Local paths, descriptions, decision notes and justifications are removed.
  - The home directory, the local user and host names, target names and owner-supplied `--redact` terms are
    redacted everywhere.
  - Review the result before sharing.

## Integrity

`safe verify` re-hashes every evidence file against the database, every recorded export against its
manifest, and the governance audit chain. Any mismatch is listed and the command exits non-zero (AC-M7-05).
