# Scanner inventory (M3; owner decision D4)

The authoritative pins are in `src/safe_framework/scanners/tools.yaml` (tools and data) and
`src/safe_framework/scanners/requirements/*.txt` (hash-locked Python environments). `safe tools
install --all` installs them into the SAFE tools directory. That is `<state>/tools` by default, i.e.
`~/Library/Application Support/SAFE/tools`; `SAFE_TOOLS_DIR` overrides it. `safe tools list` shows
what is installed and verified. Nothing is installed globally. No sudo or Homebrew changes are
involved, and no Homebrew tool is used even where one is installed: a Homebrew build is not the
publisher's binary, so it cannot be verified against the published checksum.

Release-age rule: the newest release published before 2026-11-18, matching the project's
two-week buffer. All binaries are native arm64.

## Tools

| Tool | Version | Licence | Official source | Publisher integrity | Network behaviour |
|---|---|---|---|---|---|
| Gitleaks | 8.30.1 | MIT | GitHub release `gitleaks_8.30.1_darwin_arm64.tar.gz` | SHA-256 from the release checksum file: `b40ab0ae…6a5` | none |
| OSV-Scanner | 2.7.1 | Apache-2.0 | GitHub release `osv-scanner_darwin_arm64` | SHA-256 from `osv-scanner_SHA256SUMS` plus the GitHub asset digest: `b22c0287…29f3` | offline databases only; online queries disabled |
| Syft | 1.57.2 | Apache-2.0 | GitHub release `syft_1.57.2_darwin_arm64.tar.gz` | SHA-256 from the release checksum file: `38afbcc0…5224`. The release's Sigstore bundle is **not** verified (no cosign installed) | none (update check disabled) |
| ShellCheck | 0.11.0 | GPL-3.0-only, run as a separate program | GitHub release `shellcheck-v0.11.0.darwin.aarch64.tar.gz` | GitHub asset digest `339b930f…d26f` (no checksum file is published) | none |
| Semgrep CE | 1.185.0 | LGPL-2.1-or-later (engine) | PyPI wheel plus 66 dependencies | every wheel pinned by SHA-256 (`requirements/semgrep.txt`); installed with `--require-hashes --only-binary :all:` | none (metrics, version check and registry off; sandbox denies network) |
| Bandit | 1.9.4 | Apache-2.0 | PyPI wheel plus 6 dependencies | wheels pinned by SHA-256 (`requirements/bandit.txt`) | none |
| SAFE native checks | (SAFE) | Apache-2.0 | `scanners/native_checks.py`, run by the pinned interpreter | part of SAFE | none; runs `/usr/bin/codesign` only |
| Platform tools | macOS | Apple | `/usr/bin/codesign`, `/usr/bin/sandbox-exec`, `/usr/bin/otool` (interpreter library discovery only) | signed by Apple (system) | none |

The Python tools use dedicated relocatable virtual environments built on the recorded interpreter
(Homebrew Python 3.14.10). If that interpreter is upgraded, the receipt no longer matches and
the tools are reported unavailable until reinstalled.

## Data

| Item | Version | Licence | Source | Integrity |
|---|---|---|---|---|
| Semgrep community rules (`python/`, `javascript/`, `bash/`, `generic/secrets/`) | commit `311ca4e9` | Semgrep Rules License v1.0 (local use; never redistributed by SAFE) | `codeload.github.com` tarball | commit id; tarball SHA-256 `cf2f8d72…f69f` recorded on first acquisition and then pinned |
| SAFE Semgrep rules | in this repository | Apache-2.0 | `scanners/rules/safe-macos-shell.yaml` | part of SAFE |
| CycloneDX 1.7 JSON Schema (plus SPDX and JSF schemas) | tag 1.7.2 (`349314a9`) | Apache-2.0 | `raw.githubusercontent.com` | Git commit id |
| SARIF 2.1.0 JSON Schema (errata 01) | 2.1.0-errata01 | OASIS | `docs.oasis-open.org` | none published; SHA-256 recorded |
| OSV offline databases (PyPI, npm, Go, crates.io) | snapshot `20261202T204853Z` | CC-BY-4.0 (OSV data) | `osv-vulnerabilities.storage.googleapis.com` | MD5 from the storage service's `x-goog-hash` verified; snapshot SHA-256 `63b08214…2765` recorded and bound to each scan's inputs |

The OSV snapshot is mutable intelligence, by design. Every scanner run records the snapshot it
used, so results are reproducible against that snapshot. Re-running `safe tools install osv-db`
adds a newer snapshot; it never edits an old one.

## Storage (2026-12-02)

Free space before installation: 267 GiB. The tools directory uses about 800 MiB in total (OSV
databases 278 MiB, Semgrep environment 278 MiB, Syft 81 MiB, ShellCheck 59 MiB, OSV-Scanner
54 MiB, Gitleaks 20 MiB, Bandit 9 MiB, rules and schemas 5 MiB). That is within the 2 GiB budget.
Fixtures are generated in temporary directories and removed with them.
