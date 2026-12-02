# ADR-0021: Pinned scanner acquisition and offline vulnerability intelligence

- **Status:** Accepted for M3 (pending the owner's M3 gate review)
- **Date:** 2026-12-02

## Context

D4 authorizes free, official, version-pinned scanners installed by SAFE without global changes.
The adapters must be reproducible (NFR-04), must not disclose target data (AC-M3-05), and must
record provenance.

## Decision

- **Committed manifest.** `scanners/tools.yaml` pins each tool's version, official URL and SHA-256
  (from the publisher's checksum file or GitHub's asset digest).
  - Python tools use hash-locked requirement files and `uv` with `--require-hashes --only-binary
    :all:` into relocatable virtual environments.
- **Installation is an explicit owner command** (`safe tools install`):
  - into `<state>/tools`, HTTPS only, from the allowlisted hosts, with every redirect re-checked;
  - size-capped and atomic, never overwriting, with failures quarantined;
  - receipts record source, hashes and sizes.
- **Discovery** re-hashes the executable (binaries) or checks the lock file (Python) before use.
- **OSV-Scanner runs fully offline** against per-ecosystem database snapshots that SAFE downloads
  (MD5 from the storage service verified, SHA-256 recorded). Online dependency queries (OSV API,
  deps.dev, npm audit, pip-audit) are not used. A network-disclosing adapter would require
  per-target consent.
- **Semgrep uses only local rules:** SAFE's rules plus the pinned community subset. Registry
  access, metrics and version checks are off.

## Consequences

- Scans are reproducible for a given tool version, rule set and database snapshot. Newer
  vulnerability data needs an explicit new snapshot.
- Integrity rests on publisher checksums and GitHub digests, not signatures. Syft's Sigstore bundle
  is not verified (no cosign). ShellCheck publishes no checksum file.
- Using a Homebrew-installed copy of a tool would bypass the pinned hash, so SAFE never does.
