# Evidence and reports

Everything SAFE concludes is backed by stored evidence that you can re-verify.

## What is stored

| Evidence | Examples |
|---|---|
| Snapshot | The committed tree that was assessed, with its SHA-256 and the commit |
| Scanner outputs | Raw tool output, tool versions and hashes, sandbox profile, exit status |
| AI exchanges | The approved disclosure manifest, each request and response, requested and effective model, usage |
| Runtime observations | Requests and responses, browser and ZAP observations, isolation reports, approvals and their bindings |
| Reports and exports | Every exported file with its manifest |
| Governance audit | Hash-chained, append-only record of every owner decision |

- **Location and mode.** Evidence lives under `~/SecurityAssessments/asm_<id>/` (mode 0700/0600).
- **Write order.** Each file is fsynced before the database transaction that references it.
- **Paths.** Paths from targets, models or the browser are resolved and checked for containment, so symlink escapes
  are refused.

## Reports

```bash
safe report asm_…                                   # all formats, private profile
safe report asm_… --format html,md --profile shareable --redact "internal-codename"
safe report asm_… --out ~/Desktop/report-2026-12   # into a new or empty directory
```

| File | Content |
|---|---|
| `report.json` | The canonical document (`safe-report/1`), schema-validated before writing |
| `report.sarif` | SARIF 2.1.0; `kind` follows the evidence class (`fail` for established, `review` for unverified, `notApplicable` for refuted) |
| `report.md` | Markdown, with every value escaped |
| `report.html` | Self-contained HTML: no scripts, forms or external resources, and a strict Content-Security-Policy |
| `findings.csv` | One row per finding; formula-leading cells are neutralized |
| `manifest.json` | SHA-256 of every file, the report content hash, the audit-chain head and validation results |

- **One source.** All formats render one canonical document, so they cannot disagree.
- **What every report contains.**
  - Scope and exact target identities.
  - Methodology and policies.
  - Scanners and models with their versions.
  - Standards with their pinned hashes.
  - Authorization manifests and the approval history.
  - Findings with evidence references, and coverage with explicit denominators.
  - Risk acceptances, remediation and reproducibility data.
  - Limitations, always including the statement that a completed workflow is not comprehensive assurance.
- **No PDF.** PDF is not produced; print the HTML report instead.

**Profiles.**

- *private* (default): full detail, kept local.
- *shareable*: target names become `target-1`; local paths, descriptions, notes and justifications are removed; your
  home directory, user and host names and any `--redact` terms are redacted. **Review a shareable report before
  you share it.**

SAFE never uploads a report.

## Integrity

```bash
safe verify asm_…
```

`safe verify` re-hashes every evidence file against the database, every recorded export against its manifest, and
the governance audit chain. Any mismatch is listed and the command exits non-zero. Run it before relying on old
results, after restoring a backup, and before sharing a report.
