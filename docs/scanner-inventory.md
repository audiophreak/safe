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

| OSV offline databases for distribution packages (Alpine, Debian, Ubuntu) (M8, TOOL-05) | snapshot `20261203T225825Z` | CC-BY-4.0 (OSV data) | `osv-vulnerabilities.storage.googleapis.com` | as above; ≈ 987 MB |
| Semgrep community IaC rules (`dockerfile/`, `terraform/`, `yaml/docker-compose/`, `yaml/kubernetes/`) (M8) | commit `311ca4e9` (same pinned archive) | Semgrep Rules License v1.0 (local use) | `codeload.github.com` tarball | same SHA-256 as the community rules |
| SAFE Compose rules (M8) | in this repository | Apache-2.0 | `scanners/rules_iac/safe-compose.yaml` | part of SAFE |

**M8 adapters.**
- `osv-os`: SAFE's own OS-package parser, then the pinned OSV-Scanner on a CycloneDX SBOM, offline, inside
  Seatbelt.
- `semgrep-iac`: the pinned Semgrep with the IaC rule subset.

**Evaluated and not adopted** (ADR-0033):
- Grype: database ≈ 3.5 GiB, over the budget;
- Trivy: online database updates by default, and a duplicate matcher.

**Storage after M8:** the tools directory uses ≈ 1.9 GB of the 3 GiB budget.

The OSV snapshot is mutable intelligence, by design. Every scanner run records the snapshot it
used, so results are reproducible against that snapshot. Re-running `safe tools install osv-db`
adds a newer snapshot; it never edits an old one.

## Storage (2026-12-02)

Free space before installation: 267 GiB. The tools directory uses about 800 MiB in total (OSV
databases 278 MiB, Semgrep environment 278 MiB, Syft 81 MiB, ShellCheck 59 MiB, OSV-Scanner
54 MiB, Gitleaks 20 MiB, Bandit 9 MiB, rules and schemas 5 MiB). That is within the 2 GiB budget.
Fixtures are generated in temporary directories and removed with them.

## Runtime and console tools (M6; owner authorization of 2026-12-02, 3 GiB budget)

Pins live in `src/safe_framework/runtime/tools.py` (tool images), `pyproject.toml`/`uv.lock`
(Python) and `console/package.json`/`package-lock.json` (console build). `safe runtime tools status`
shows what is installed and verified.

| Tool | Version | Licence | Source | Integrity | Where it runs |
|---|---|---|---|---|---|
| Chromium headless shell (`safe-tool/safe-browser`) | `158.0.8127.36-r0` | BSD-3-Clause (Chromium) and component licences | Alpine v3.24 community repository | APK signatures verified by `apk`; built on the digest-pinned base; image id bound to the receipt | Only inside an isolated replica's internal network, one hardened container per action |
| OWASP ZAP (`safe-tool/safe-zap`) | 2.17.0 | Apache-2.0 | GitHub release `ZAP_2.17.0_Crossplatform.zip` (286,652,857 bytes) | Publisher SHA-256 `94c8f767…fbff0` checked before unpacking (links skipped, traversal refused) | Same; `-cmd -silent` (no update checks or telemetry); SAFE-built automation plan |
| OpenJDK JRE (in `safe-zap`) | `openjdk21-jre-headless=21.0.13.1_p2-r0` | GPL-2.0 with Classpath Exception | Alpine v3.24 | APK signatures | Inside `safe-zap` only |
| Playwright (Python) | 1.65.2 (+ greenlet 3.5.6) | Apache-2.0 | PyPI via `uv.lock` (hashes) | uv lock hashes; extra `browser`, dev group | Host process; drives the containerized Chromium over CDP through the relay |
| Chrome for Testing headless shell (host) | 159.0.8154.6 (+ FFmpeg) | BSD-3-Clause and component licences | Playwright's CDN (Google's Chrome for Testing build) | No publisher checksum exists: trust on first use; tree hashes in `playwright-browsers/receipt.json` | Host, **only** to validate SAFE's own console on loopback; never used against targets |
| cryptography | 50.0.2 | Apache-2.0 / BSD | PyPI via `uv.lock` | uv lock hashes | Host; per-environment test PKI |
| Console build dependencies | 637 npm packages (next 16.4.5, react 19.3.0, tailwindcss 4.3.5, …) | see `console/package-lock.json` | npm registry, snapshot date 2026-11-17 | registry signatures verified (`npm audit signatures`); install scripts disabled | Build time only; Node.js is never needed at runtime |

Rejected options: the official `zaproxy/zap-bare` image (amd64 only) and `zap-stable` (≈ 1.05 GB
compressed on arm64, which would exceed the budget together with a browser); ZAP 2.17.1 (published
inside the two-week buffer); the owner's personal browser (never used).

Measured storage (2026-12-02): ≈ 2.95 GB in total, within 3 GiB (3.22 GB). The breakdown is in
m6-implementation §6. Tool images use Docker's conservative unique size: 1.02 GB for the browser and
0.88 GB for ZAP, whose unpacked content is ≈ 0.5 GB.

## Git-history secrets (M7)

`gitleaks-history` uses the same pinned Gitleaks 8.30.1 binary. It scans SAFE's read-only history view in `dir`
mode inside the scanner sandbox: every blob reachable from the pinned commit that is not in the current tree,
extracted through hardened Git plumbing. Gitleaks never runs against the target repository (ADR-0032). No new
tool was installed.

