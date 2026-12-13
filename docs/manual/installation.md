# Installation

## Supported platform

| Requirement | Detail |
|---|---|
| Operating system | macOS on Apple silicon (arm64). SAFE's pinned scanner manifest is darwin-arm64 only. Linux and Windows are **not supported** in 1.1.0 |
| Python | 3.13 or 3.14 |
| [uv](https://docs.astral.sh/uv/) | Installs SAFE as an isolated command-line tool; can also install a managed Python |
| Git | Used read-only to snapshot target repositories |
| Disk | About 1 GB for SAFE and the application scanners; per assessment, the configured quota (10 GiB) with twice that free at start, plus a 5 GiB reserve |
| Optional: Docker Desktop | Only for dynamic testing of container replicas ([Dynamic testing](dynamic-testing.md)) |
| Optional: [GitHub CLI](https://cli.github.com/) | To verify the release attestations below |

SAFE needs no administrator rights, installs no launch agent and changes no system setting.

## Install a release

Every release on [GitHub Releases](https://github.com/audiophreak/safe/releases) contains:

| File | Content |
|---|---|
| `safe_assessment_framework-<version>-py3-none-any.whl` | The installable package, including the SAFE Console |
| `safe_assessment_framework-<version>.tar.gz` | The source distribution |
| `safe-assessment-framework.cdx.json` | CycloneDX SBOM of the installed Python environment |
| `build-provenance-unsigned.json` | SAFE's own build record (unsigned; the signed provenance is the GitHub attestation) |
| `SHA256SUMS` | SHA-256 of every file above |

### 1. Download and verify

!!! note "1.2.0 is a readiness candidate"
    Until the owner publishes v1.2.0, these commands apply to the latest published release: replace `1.2.0` with
    `1.1.0`.

```bash
mkdir -p ~/Downloads/safe-1.2.0 && cd ~/Downloads/safe-1.2.0
gh release download v1.2.0 --repo audiophreak/safe
shasum -a 256 -c SHA256SUMS
gh attestation verify safe_assessment_framework-1.2.0-py3-none-any.whl --repo audiophreak/safe
```

- `shasum -c` must report `OK` for every file.
- `gh attestation verify` checks the signed build-provenance attestation that GitHub Actions created when it built
  the wheel from the tagged source. It must end with a successful verification. Repeat it for the `.tar.gz` if you
  install from source.
- The SBOM is attested as well:

  ```bash
  gh attestation verify safe_assessment_framework-1.2.0-py3-none-any.whl --repo audiophreak/safe --predicate-type https://cyclonedx.org/bom
  ```

Do not install a file whose checksum or attestation does not verify.

### 2. Install the command

```bash
uv tool install --python 3.14 ./safe_assessment_framework-1.2.0-py3-none-any.whl
safe --version
```

- uv installs SAFE into its own isolated environment and puts `safe` on your `PATH` (`~/.local/bin`; run
  `uv tool update-shell` once if that directory is not on your `PATH`).
- `--python 3.14` makes uv use Python 3.14 and download a managed copy if none is installed. Keep it: without it, uv
  may pick an older interpreter it already manages and fail with "No solution found … Python>=3.13" (observed once
  with an extra; SAFE needs Python 3.13 or newer).
- SAFE's direct dependencies are pinned to exact versions. They are downloaded from PyPI during the installation.

**Optional extras.**

| Extra | Adds | Needed for |
|---|---|---|
| `api` | The official Anthropic Python SDK (`anthropic`) | The official API provider ([AI providers](ai-providers.md)) |
| `browser` | Playwright for Python | Driving SAFE's containerized browser in dynamic sessions |

```bash
uv tool install --python 3.14 './safe_assessment_framework-1.2.0-py3-none-any.whl[api,browser]'
```

Installing an extra enables nothing by itself. Every provider and capability still needs its own configuration and
authorization.

### 3. First-run steps

```bash
safe doctor
safe init
safe self-test
```

`safe self-test` validates the installation's engine on synthetic fixtures in a temporary SAFE home, and removes it
afterwards. Then install the scanners and continue with [Getting started](getting-started.md).

## Install the standards catalogs (optional, recommended)

Coverage against OWASP ASVS, CWE validation and CVSS v4.0 scoring need the official catalogs. SAFE ships their
descriptors (URL, version, expected SHA-256 and licence) but not the catalogs themselves.

```bash
safe standards list                        # descriptors and what is imported
safe standards import owasp-asvs --fetch   # download over HTTPS, verify the pinned SHA-256, normalize
safe standards import mitre-cwe --fetch
safe standards import first-cvss-v4-tables --fetch
safe standards verify                      # re-hash every installed catalog
```

Offline: download the official artifact yourself and use `--from-file PATH` (or `--component NAME=PATH` for
multi-file artifacts). An artifact whose hash differs from the descriptor is refused. See [Standards](standards.md).

## Install from source (contributors)

```bash
git clone https://github.com/audiophreak/safe.git && cd safe
uv sync --locked            # exact, hash-locked dependencies from uv.lock
uv run safe --version
```

A source checkout runs every command as `uv run safe …`. Rebuilding the console needs Node.js 26 and npm
(`python3 tools/build_console.py`). Development rules are in
[`docs/development.md`](https://github.com/audiophreak/safe/blob/main/docs/development.md).

## Where SAFE keeps its data

| Path | Content | Mode |
|---|---|---|
| `~/Library/Application Support/SAFE/` | State: `config.yaml`, `state.db`, logs, the tools directory, imported catalogs | 0700 / 0600 |
| `~/SecurityAssessments/` | Evidence: snapshots, scanner outputs, AI exchanges, reports | 0700 / 0600 |

Override them with `--state-dir` / `SAFE_STATE_DIR` and `--evidence-dir` / `SAFE_EVIDENCE_DIR`. Both directories are
private: never commit them, never sync them to shared storage, and back them up as described in
[Backup and recovery](backup-recovery.md).
