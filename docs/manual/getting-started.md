# Getting started

This chapter takes you from an installed SAFE to a first static assessment, report and release decision, in
about fifteen minutes plus download time. Every step stays on your Mac.

**Prerequisites:** SAFE installed as described in [Installation](installation.md), and a Git repository you own or
are authorized to assess. The examples use the placeholder `~/Projects/example-app`.

## 1. Check the environment

```bash
safe doctor
```

`safe doctor` is read-only. It checks Python, SQLite, process inspection, Git, the private directories, free disk
space, the service port, SAFE's pinned scanners and the AI providers. Exit code 5 means a mandatory check failed:
fix it before continuing ([Troubleshooting](troubleshooting.md)).

## 2. Initialize SAFE

```bash
safe init
```

This creates SAFE's private state directory (`~/Library/Application Support/SAFE`, mode 0700), the evidence
directory (`~/SecurityAssessments`, 0700), the default configuration (`config.yaml`, 0600) and the database.
Running it again is harmless.

## 3. Install the scanners

```bash
safe tools install gitleaks osv-scanner osv-db syft shellcheck semgrep semgrep-rules bandit cyclonedx-schema sarif-schema
safe tools list
```

SAFE downloads each pinned tool or dataset from its official source, verifies its SHA-256 and installs it into
its own tools directory. It never uses scanners found on your `PATH`. The set above covers application
repositories (about 800 MB on disk). `safe tools install --all` adds the container and infrastructure-as-code data
(`osv-db-os`, `semgrep-rules-iac`; about 1 GB more). A scanner that is missing makes its checks `NOT TESTED`; it is
never treated as a clean result.

## 4. Register a target

```bash
safe target add ~/Projects/example-app --name example-app --attest
```

`--attest` records your statement that you own the code or are authorized to assess it. SAFE never modifies the
repository: it takes a snapshot of the committed tree (`HEAD` by default) before any analysis. AI phases stay
disabled for the target unless you allow them (see [AI providers](ai-providers.md)).

## 5. Run a quick static assessment

```bash
safe assess example-app --static --wait
```

The assessment snapshots the repository and runs the sandboxed scanners. With `--wait` the command returns when the
assessment reaches a final state, normally `COMPLETED` or `COMPLETED_WITH_LIMITATIONS`; the second means some part
could not run (for example a scanner that is not installed), and the limitation is listed. Note the assessment ID
(`asm_…`) that SAFE prints.

```bash
safe status asm_…          # state, phases and limitations
safe findings list asm_…   # findings with severity, location, CWE and evidence class
```

## 6. Produce the report and the release decision

```bash
safe report asm_…          # JSON, SARIF, Markdown, HTML and CSV in the assessment's private reports folder
safe gate evaluate asm_…   # GO / CONDITIONAL GO / NO-GO / INSUFFICIENT EVIDENCE, with every reason
safe verify asm_…          # re-hash evidence, exports and the audit chain
```

The release decision is evidence-based. A static-only assessment verifies few requirements, so expect
`CONDITIONAL GO` or `INSUFFICIENT EVIDENCE` with explicit reasons, not an unqualified GO. See
[Release gates](release-gates.md) and [Findings and severity](findings.md).

## 7. Open the console (optional)

```bash
safe console
```

This starts SAFE's local service on `127.0.0.1:48765` and opens your browser with a one-time sign-in link.
`safe console stop` stops the service. See [The SAFE Console](console.md).

## Next steps

- [Tutorials](tutorials.md): an AI-assisted review with the manual workflow, and a dynamic session against a
  replica.
- [Targets and authorization](targets-and-authorization.md): what you are attesting, and how dynamic testing is
  authorized.
- [Known limitations and accepted risks](limitations.md).
