# Public-repository security

SAFE is developed in a public repository. This chapter is for contributors and for anyone who wants to check how
SAFE keeps private material out of it. As a user, the rule that matters is simple: **your assessment data never
belongs in any repository.**

## Private data stays outside the repository

- Runtime state (`~/Library/Application Support/SAFE`) and evidence (`~/SecurityAssessments`) live outside any
  checkout by design. The repository's `.gitignore` adds a second line of defence against copies of databases,
  evidence, snapshots, local configuration and authorization manifests.
- Examples and fixtures use synthetic targets and placeholder paths such as `~/Projects/example-app`.
- Synthetic secret-shaped test values are assembled at run time, so they never appear as literals that scanners or
  compiled bytecode would carry.

## The disclosure check

```bash
python3 tools/public_release_check.py               # working tree, compiled constants, workflows, gitleaks
python3 tools/public_release_check.py --history     # plus the full Git history and commit metadata
python3 tools/public_release_check.py --artifacts DIR   # built wheel and sdist
```

The check runs before every commit intended for publication, in hosted CI, and against every release artifact. It
looks for:

- personal paths, usernames, e-mail addresses, host names, serial numbers and session ids;
- token-shaped strings and high-entropy assignments to secret-like names;
- secrets found by a pinned, checksum-verified Gitleaks;
- workflow hygiene: least-privilege `permissions`, actions pinned to full commit SHAs, `persist-credentials: false`,
  and no `pull_request_target` with untrusted checkout.

## Supply chain

- **Python dependencies** are pinned exactly and hash-locked in `uv.lock`. A two-week release-age buffer
  (`[tool.uv] exclude-newer`) keeps freshly published versions out.
- **Scanners and data** are pinned by SHA-256 to official sources.
- **Releases** are built from the tagged tree in GitHub Actions. The build is reproducible (two byte-identical
  builds are required) and carries `SHA256SUMS`, a CycloneDX SBOM, and signed build-provenance and SBOM
  attestations.
- **Dependency alerts** are triaged and dispositioned in the open. Upgrades respect the release-age buffer
  ([`dependency-alert-triage.md`](https://github.com/audiophreak/safe/blob/main/docs/dependency-alert-triage.md)).

## Reporting a vulnerability in SAFE

Follow [`SECURITY.md`](https://github.com/audiophreak/safe/blob/main/SECURITY.md). Do not open a public issue for a
vulnerability, and never attach assessment evidence, real findings or credentials to an issue.
