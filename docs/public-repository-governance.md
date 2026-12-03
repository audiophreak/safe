# Public repository governance

Status: M0 design, updated in M1. Repository is local only (intended public name
`audiophreak/safe`); publication is blocked until the checks below pass and the owner authorizes
it (PUB-03).

## 1. Licence recommendation

**Decided: Apache License 2.0** (owner decision D2, 2026-12-01; ADR-0010). Dependency licences are
reviewed in [third-party-licensing.md](third-party-licensing.md).

| Option | Pros | Cons |
|---|---|---|
| Apache-2.0 | Explicit patent grant and patent-retaliation clause (relevant for security tooling that may implement detection techniques); clear contribution terms (§5); NOTICE mechanism for attributions; compatible with GPLv3 consumers | Slightly longer; differs from the owner's other repos (MIT) |
| MIT | Shortest; consistent with developer-platform, templates, Claude Status | No explicit patent grant; contribution terms implicit |
| AGPL-3.0 / GPL-3.0 | Keeps derivatives open | Discourages adoption/integration; heavier compliance |

Third-party content keeps its own licence: OWASP catalogs (CC BY-SA 4.0) are imported at runtime,
not merged into Apache-licensed code; any vendored catalog lives under `standards/vendored/` with
its licence file and attribution. SAFE-authored Semgrep rules are Apache-2.0. A
`THIRD_PARTY_NOTICES.md` will list bundled dependencies (generated at release).

## 2. Repository contents policy

Never committed: real assessment findings/evidence/snapshots, private source, credentials or
tokens, personal paths/usernames/e-mail addresses/hostnames/serials, local machine configuration,
names of private projects as assessment examples, Claude session IDs. Examples use synthetic
targets (`examples/`, `fixtures/`).

## 3. Public-release validation procedure

`tools/public_release_check.py` (stdlib only; delivered in M0, extended in M1 to SAFE runtime
artifacts — state databases, WAL/SHM, service records, CLI/launch tokens, runner/service logs,
coverage data, snapshot manifests —, SAFE-minted token formats, e-mail addresses outside reserved
domains, absolute paths in packaging metadata/lockfiles, commit-metadata identities and built
artifacts via `--artifacts DIR`) checks the working tree and,
with `--history`, every blob in Git history:

1. Personal identifiers: home-directory paths for real users (`/Users/<name>/`, `/home/<name>/`)
   other than documented placeholders, configured e-mail addresses (read from `git config`, never
   hard-coded), hostname.
2. Secret patterns: private keys, common token prefixes (GitHub, Anthropic, OpenAI, AWS, Slack,
   npm, PyPI), high-entropy assignments to secret-like names.
3. Forbidden files: `.env*` (except `.env.example`), `*.db`, `*.sqlite`, `*.pem`, `*.key`,
   evidence/snapshot directories, `CLAUDE.local.md`, `.claude/settings.local.json`.
4. Gitleaks runs over four scopes when installed: the publishable tree plus compiled constants, the whole
   workspace including git-ignored files, the history and the artifacts (docs/development.md#disclosure-check-scopes).
   Absence is reported as a gap, not a pass. Since M7 every publishable Python file is also checked for
   secret-shaped *compiled* constants (docs/disclosure-failure-2026-12-03.md).
5. Workflow checks (from M1 CI): `permissions` declared, actions pinned to 40-char SHAs, no
   `pull_request_target` checking out PR code, `persist-credentials: false`; zizmor when available.
6. Release artifacts (M9): same scans on built wheels/archives and the SBOM.

Exit code 0 only when every check ran and passed; any skipped mandatory check fails the run.

## 4. GitHub configuration (applied at publication, with owner authorization)

- Branch protection / ruleset on `main`: PR required, status checks required, linear history,
  no force push, no deletion; signed commits recommended.
- Secret scanning + push protection, private vulnerability reporting, Dependabot alerts and
  version updates (actions, pip, npm) — availability for public repos to be confirmed at
  publication, and any paid feature avoided.
- CODEOWNERS for `.github/`, `src/safe/policy/`, `src/safe/supervision/`, `prompts/`.
- Workflows: `permissions: contents: read` default; jobs elevate minimally; fork PRs get no
  secrets; no self-hosted runners; actions pinned to SHAs with version comments.
- Releases: built in Actions from a tag; wheel + sdist + console bundle; SHA256SUMS; CycloneDX
  SBOM; build provenance attestation (`actions/attest-build-provenance`, SLSA Build L2+);
  `gh attestation verify` documented for users.

## 5. CI cost and usage

Public repositories receive free standard GitHub-hosted runner minutes under GitHub's current
terms (re-verify at publication); macOS runners are the expensive class and are used only for
macOS-specific jobs at milestones. Plan:

| Workflow | Trigger | Runners | Est. per run |
|---|---|---|---|
| `ci.yml` (lint, unit, contract, security regression, public-release check) | PR + push to main | ubuntu-latest | ~6–10 min |
| `macos.yml` (supervision, power assertions, macOS adapters) | Milestone tags, manual | macos-latest (arm64) | ~10–15 min |
| `e2e.yml` (Playwright console E2E) | Milestones, manual | ubuntu-latest | ~10 min |
| `release.yml` | Tag | ubuntu + macos | ~20 min |

No paid services, no self-hosted runners, no hosted CodeQL default setup assumed free for private
contexts. Recurring costs: none expected; tracked in this document.

## 6. Separation of public development and private operations

- Public repo: framework code, synthetic fixtures, sanitized demo reports.
- Private: `~/Library/Application Support/SAFE`, `~/SecurityAssessments`, target registrations,
  authorization manifests, real reports.
- Findings about third-party software or the owner's applications are never published without
  explicit owner authorization; coordinated disclosure guidance lives in the manual.
