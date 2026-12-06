# Scanners

SAFE runs pinned, checksum-verified scanners inside a macOS Seatbelt sandbox with no network access. A scanner that
is missing, fails or produces partial output is reported as such. **A scanner failure is never treated as a clean
result.**

## Pinned tools

| Tool | Version | Licence | Used for |
|---|---|---|---|
| Gitleaks | 8.30.1 | MIT | Secrets in the snapshot and in Git history |
| OSV-Scanner | 2.7.1 | Apache-2.0 | Known-vulnerable dependencies, against offline OSV databases |
| Syft | 1.57.2 | Apache-2.0 | CycloneDX SBOM of the target (standard and deep) |
| ShellCheck | 0.11.0 | GPL-3.0-only (run as a separate program) | Shell scripts |
| Semgrep CE | 1.185.0 | LGPL-2.1-or-later (engine) | SAST with community rules and SAFE's own rules; container and compose rules |
| Bandit | 1.9.4 | Apache-2.0 | Python SAST (standard and deep) |
| SAFE native checks | part of SAFE | Apache-2.0 | macOS configuration: Info.plist, entitlements, code signature, launchd, shell |

| Data | Licence |
|---|---|
| Semgrep community rules (pinned commit) | Semgrep Rules License v1.0: local use, never redistributed by SAFE |
| OSV offline databases (language ecosystems; `osv-db-os` adds OS packages for container images) | CC-BY-4.0 |
| CycloneDX 1.7 and SARIF 2.1.0 JSON Schemas | Apache-2.0 / OASIS |

```bash
safe tools list                  # what is installed and verified, licence, network behaviour
safe tools install semgrep       # one item; --all for everything
```

- **Verification.** Each download is checked against its pinned SHA-256 before installation. Python-based tools are
  installed with hash-locked requirements.
- **Location.** Everything goes into SAFE's tools directory (`~/Library/Application Support/SAFE/tools`; override
  with `SAFE_TOOLS_DIR`). Nothing is installed globally, and SAFE never uses a scanner from your `PATH` or Homebrew.
- **Re-verification.** If the Python interpreter that built a tool environment is upgraded, the tool is reported
  unavailable until you reinstall it.

## Phases

| Phase | Tools | Capability |
|---|---|---|
| Secrets | Gitleaks (tree), Gitleaks (history) | `secrets` |
| Dependencies and SBOM | OSV-Scanner (language packages, OS packages), Syft | `sca` |
| SAST | Semgrep, ShellCheck, Bandit | `sast` |
| Configuration | SAFE native checks, Semgrep IaC rules | `iac_config` |

`safe scans list asm_…` shows every scanner run with its tool version, outcome (including `unsupported`, `failed`
and `partial`) and coverage.

## External results

```bash
safe findings import-sarif asm_… results.sarif
```

SARIF 2.1.0 from another tool is validated and stored as scanner observations. Imported results are never confirmed
findings.

## Swift and Objective-C (1.1.0)

SAFE adds its own rule pack, `safe-swift-objc.yaml`, because the pinned community registry has no Swift rules. It
covers ten weakness classes (see [Native macOS testing](macos-testing.md)). Objective-C has no Semgrep parser, so its
rules match text (regex) and are weaker than the Swift rules. Measured once on an independently written held-out set:
26 of 29 planted conditions found and one false positive on hardened code, below the 90 % target; the misses are
listed in [Limitations](limitations.md). No compiler-based analysis (SAFE does not build targets).

## What the scanners do not cover

- Infrastructure as code is covered for Dockerfiles, Compose, Kubernetes and Terraform (`semgrep-iac`); RPM-based and
  unknown distributions, Windows images and images in registries are reported UNSUPPORTED (never clean).
- No IAST or fuzzing.
- Scanner severities are the tools' own rule severities. A declared deployment context adds a contextual severity
  beside them for network-delivered weaknesses on local-only targets ([Targets and authorization](targets-and-authorization.md)).

Full inventory with sources and integrity data:
[`scanner-inventory.md`](https://github.com/audiophreak/safe/blob/main/docs/scanner-inventory.md).
