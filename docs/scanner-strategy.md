# Scanner strategy

## 1. Principles

- Deterministic tools first; AI review complements them, never replaces them.
- Each tool must justify itself by incremental coverage; redundant tools are optional only.
- SAFE never installs tools automatically. `safe doctor` reports what is present, its version,
  architecture and path; installation is an owner action (an optional `packaging/Brewfile.scanners`
  will be provided at M3).
- A tool failure, timeout, unsupported target or unparsable output produces an explicit coverage
  gap (`NOT TESTED` / `COMPLETED_WITH_LIMITATIONS`), never a clean result.
- Tools that send data off the machine (dependency names/versions, code) are flagged in the
  configuration UI and require per-target consent; an offline mode is preferred where available.

## 2. Local inventory (verified read-only, 2026-12-01)

| Present | Missing |
|---|---|
| gitleaks, shellcheck, jq, git, gh, Docker 29.9.3, Xcode 27.2 (xcodebuild, clang analyzer), Swift 6.4.2, codesign, spctl, caffeinate, uv 0.13.10, Python 3.14.10, Node 26.13.1 | semgrep, codeql, osv-scanner, trufflehog, OWASP ZAP, trivy, syft, scorecard, bandit, pip-audit, schemathesis, swiftlint, zensical (not on PATH; available per-project via uv) |

No tools were installed during M0.

## 3. Tool evaluation and tiers

Licence and network facts below are from the tools' public documentation as generally known;
items marked † must be re-verified against the tool's current licence at M3 before integration.

| Tool | Coverage | Licence | ARM64 | Network / disclosure | Tier | Rationale |
|---|---|---|---|---|---|---|
| Gitleaks | Secrets in files and Git history | MIT | Native | None | **Mandatory** | Fast, offline, SARIF output |
| OSV-Scanner | SCA across npm, PyPI, SwiftPM, Go, … | Apache-2.0 | Native | Queries osv.dev with package names/versions; offline DB mode available | **Mandatory** | Broadest ecosystem coverage incl. SwiftPM; offline mode avoids disclosure |
| Semgrep CE | Multi-language SAST (TS/JS, Python, Swift (limited), shell, YAML) | Engine LGPL-2.1; registry rules under Semgrep Rules License† | Native | None when rules are local; registry fetch is network | **Mandatory** | Custom SAFE rules (`rules/`) licensed with SAFE; registry rules only if licence permits the use |
| Syft | SBOM (CycloneDX 1.7 / SPDX) | Apache-2.0 | Native | None | **Mandatory** | SBOM for every Standard/Deep assessment |
| Platform tools: `codesign`, `spctl`, `plutil`, `otool`, `stapler`, `launchctl print` (read), `log` | Signing, entitlements, hardened runtime, notarization, linked libraries, launchd config | Apple | Native | None (stapler validate may contact Apple — optional) | **Mandatory (macOS profile)** | Only authoritative source for macOS distribution integrity |
| ShellCheck | Shell script defects (injection-prone quoting) | GPL-3.0 (invoked as external process) | Native | None | Recommended (P0 for macOS/shell) | Both real-world targets ship shell scripts |
| Xcode static analyzer (`xcodebuild analyze`) | C/ObjC memory/API misuse; limited Swift | Apple | Native | None | Recommended | Requires building target — runs only in isolated build workspace |
| SwiftLint | Style + a few safety rules | MIT | Native | None | Optional | Low security yield; useful for force-unwrap/`try!` hotspots |
| npm audit | npm advisories | Artistic-2.0 (npm) | Native | Sends dependency tree to registry | Recommended (consent) | Complements OSV with GitHub advisories metadata |
| pip-audit | PyPI advisories | Apache-2.0 | Native | Queries PyPI/OSV | Recommended (Python profile) | |
| Bandit | Python SAST | Apache-2.0 | Native | None | Recommended (Python profile) | Python-specific patterns beyond Semgrep defaults |
| Trivy | Containers, IaC, Dockerfile, filesystem SCA | Apache-2.0 | Native | Downloads vulnerability DB | Recommended (container profile) | Container-deployed targets; pin version and verify release signature |
| zizmor | GitHub Actions workflow security | MIT† | Native | None | Recommended (supply chain) | Not in the brief's list; added because both real targets use GitHub Actions |
| OWASP ZAP | DAST (passive + active scan, spidering) | Apache-2.0 | Java (arm64 JRE) | Only to manifest targets | Recommended (web dynamic) | Run in daemon mode, API key, bound to loopback, scope-locked |
| Schemathesis | Property-based API testing from OpenAPI | MIT | Native (Python) | Only to manifest targets | Recommended (API dynamic) | REST APIs are a P0 profile |
| Playwright | Browser automation for authz/flow tests | Apache-2.0 | Native | Only to manifest targets | Recommended (web dynamic) | Also SAFE's own E2E test tool |
| CodeQL | Deep dataflow SAST | GitHub CodeQL Terms† — free for open-source codebases and research; **not licensed for private code without GitHub Advanced Security** | Native | None locally | Optional, licence-gated per target | SAFE records target visibility; refuses CodeQL on private targets unless the owner declares a licence |
| TruffleHog | Secrets with live verification | AGPL-3.0 | Native | Verification contacts third-party APIs | Optional | Overlaps Gitleaks; verification must stay disabled (`--no-verification`) |
| OpenSSF Scorecard | Repository practices | Apache-2.0 | Native | GitHub API (token) | Optional | Useful only for published repos; never sends private repo data without consent |

## 4. Scanner adapter contract (M3)

```python
class ScannerAdapter(Protocol):
    id: str                                   # "gitleaks"
    def discover(self) -> ToolInfo: ...       # path, version, sha256, arch, licence note
    def supports(self, target: TargetFacts) -> Support: ...   # SUPPORTED | PARTIAL | UNSUPPORTED (+ reason)
    def plan(self, target: TargetFacts, cfg: ScannerConfig) -> list[WorkUnit]: ...
    def build_invocation(self, unit: WorkUnit) -> Invocation: ...
        # argv list only, cwd inside snapshot, env allowlist, network policy, timeout, output paths
    def interpret(self, unit: WorkUnit, result: ProcessResult) -> ScanOutcome: ...
        # exit-code table → SUCCESS_FINDINGS | SUCCESS_CLEAN | TOOL_ERROR | TIMEOUT | CANCELLED | PARTIAL
        # validates output schema; clean only when exit code AND output both prove completion
    def normalize(self, outcome: ScanOutcome) -> list[NormalizedFinding]: ...
    def coverage(self, outcome: ScanOutcome) -> CoverageRecord: ...  # files/ecosystems scanned, skipped, errors
```

- Invocation runs through the supervision layer (process group, timeout, cancellation,
  resource limits) and the policy layer (path containment, egress).
- Raw outputs are stored as evidence (hashed) before normalization.
- Contract tests per adapter: version discovery, unsupported target, non-zero exit, timeout,
  cancellation mid-run, truncated output, malicious output (oversized, invalid UTF-8, HTML
  payloads), and the "failure is not clean" assertion.

## 5. Depth mapping (as implemented in M3)

| Depth | Scanners |
|---|---|
| Quick | Gitleaks (snapshot content), OSV-Scanner (offline databases), Semgrep (SAFE rules + pinned community subset), ShellCheck, SAFE native checks |
| Standard | Quick + Syft SBOM (CycloneDX 1.7) + Bandit |
| Deep | Same scanners as Standard in M3 (Xcode analyzer, CodeQL, dynamic tools deferred; see m3-implementation §5) |

M3 deviations from the original tier table: Trivy, zizmor, pip-audit and npm audit were evaluated
and deferred (rationale in m3-implementation §5). Git-history secret scanning is not performed,
because snapshots are content-only and SAFE does not run `git` on targets inside the sandbox.
All tools are installed by `safe tools install` from pinned official sources rather than by a
Brewfile.
