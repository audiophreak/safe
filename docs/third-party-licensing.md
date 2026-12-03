# Third-party licensing review (D2)

SAFE's own code and documentation are Apache-2.0 (ADR-0010). That licence does **not** apply to
third-party dependencies or standards catalogs, which keep their own terms. Reviewed 2026-12-01
from the installed distributions' metadata (`License-Expression` / classifiers) for the exact
versions locked in `uv.lock`. SAFE vendors none of these packages; they are installed by `uv`.

## Runtime dependencies (installed with SAFE)

| Package | Version | Licence | Notes |
|---|---|---|---|
| fastapi | 0.163.1 | MIT | |
| starlette | 1.10.0 | BSD-3-Clause | |
| uvicorn | 0.54.0 | BSD-3-Clause | |
| pydantic / pydantic-core | 2.14.3 / 2.50.4 | MIT | |
| typer | 0.29.1 | MIT | |
| click | 8.5.1 | BSD-3-Clause | |
| rich | 15.0.0 | MIT | via typer |
| markdown-it-py / mdurl / pygments | 4.3.0 / 0.1.2 / 2.21.0 | MIT / MIT / BSD-2-Clause | via rich |
| shellingham | 1.5.4 | ISC | via typer |
| pyyaml | 6.0.3 | MIT | |
| httpx / httpcore / h11 | 0.28.1 / 1.0.9 / 0.16.0 | BSD-3-Clause / BSD-3-Clause / MIT | |
| anyio / idna | 4.16.0 / 3.20 | MIT / BSD-3-Clause | |
| certifi | 2026.10.23 | **MPL-2.0** | file-level copyleft; used unmodified as a dependency (compatible with Apache-2.0 distribution of SAFE; modifications to certifi files would have to be published) |
| annotated-types, annotated-doc, typing-inspection | 0.8.0, 0.0.6, 0.4.5 | MIT | |
| typing-extensions | 4.16.0 | PSF-2.0 | |
| opentelemetry-api | 1.45.2 | Apache-2.0 | pulled in by FastAPI; API package only — no SDK or exporter is installed, so no telemetry is emitted |

## Development-only dependencies (not shipped)

pytest 9.2.0 (MIT), pytest-cov 7.1.0 (MIT), coverage 7.17.3 (Apache-2.0), ruff 0.17.5 (MIT),
mypy 2.4.1 (MIT), mypy-extensions 1.2.0 (MIT), librt 0.16.0 (MIT), ast-serialize 0.13.1 (MIT),
pathspec 1.1.1 (MPL-2.0), types-PyYAML (Apache-2.0), iniconfig (MIT), pluggy (MIT),
packaging 26.3 (Apache-2.0 OR BSD-2-Clause). colorama (BSD-3-Clause) is locked for Windows only.

## Result

All dependencies use permissive or weak file-level copyleft licences compatible with distributing
SAFE under Apache-2.0. No dependency source is copied into the repository. A NOTICE/attribution
bundle for binary releases is an M9 deliverable.

## Standards catalogs (M2)

Catalogs keep their own licences and are imported with recorded provenance, not relicensed. Known
example: OWASP ASVS is CC BY-SA 4.0 (share-alike) — it is never vendored into the Apache-2.0 tree
without an explicit decision; SAFE stores source descriptors and hashes and caches downloaded
copies in the private state directory (standards-strategy, AC-M2-06).

Descriptors committed in M2 (`src/safe_framework/standards/descriptors/`). Official content is never
vendored; it is imported at run time into the private state directory. `safe standards licences`
prints this table from the descriptors.

| Catalog | Licence / terms | Redistribution | Vendored |
|---|---|---|---|
| OWASP ASVS 5.0.0 | CC BY-SA 4.0 | share-alike | no |
| OWASP Top 10:2025, API Security Top 10:2023, WSTG 4.2, MASVS 2.1.0 | CC BY-SA 4.0 | share-alike | no |
| MITRE CWE 5.0, CWE Top 25 2025 (view 1435) | CWE Terms of Use | permitted with attribution | no |
| FIRST CVSS v4.0 reference tables (cvss-v4-calculator) | BSD-2-Clause (CVSS itself owned by FIRST, used by permission) | permitted with attribution | no |
| SAFE native macOS baseline 1.0.0, SAFE shell/launchd baseline 1.0.0 | Apache-2.0 (SAFE-authored) | permitted with attribution | yes (SAFE's own work) |

The CVSS v4.0 algorithm in `standards/cvss4.py` is an independent Python implementation aligned with
the FIRST reference implementation's behaviour; no reference source is copied, and the numeric tables
are loaded only from the imported official files.

## Scanner tools (M3; installed separately, not redistributed)

| Tool / data | Licence | Notes |
|---|---|---|
| Gitleaks 8.30.1 | MIT | official release binary |
| OSV-Scanner 2.7.1 | Apache-2.0 | official release binary |
| Syft 1.57.2 | Apache-2.0 | official release binary |
| ShellCheck 0.11.0 | GPL-3.0-only | separate program; never linked |
| Semgrep CE 1.185.0 | LGPL-2.1-or-later | separate program in its own environment |
| Bandit 1.9.4 | Apache-2.0 | separate program in its own environment |
| Semgrep community rules (subset) | Semgrep Rules License v1.0 | used locally; never redistributed |
| OSV database snapshots | CC-BY-4.0 | downloaded per installation |
| CycloneDX 1.7 schema | Apache-2.0 | validation only |
| SARIF 2.1.0 schema | OASIS | validation only |
| `jsonschema` 4.25.1 (+ `referencing`, `jsonschema-specifications`, `rpds-py`) | MIT / MIT / MIT / MIT | new runtime dependency (schema validation) |

## External tools (M3+)

Scanners (gitleaks, semgrep, osv-scanner, …) are installed by the owner and invoked as separate
programs; SAFE does not bundle them. Their licences are reviewed when adapters are added.

## Console and runtime tools (M6)

| Component | Licence | Use |
|---|---|---|
| `cryptography` 50.0.2 | Apache-2.0 OR BSD-3-Clause | Runtime dependency (per-environment test PKI) |
| `playwright` 1.65.2 (+ `greenlet`, `pyee`) | Apache-2.0 / MIT / MIT | Optional extra `browser` and dev group; drives SAFE's containerized Chromium |
| Next.js 16.4.5, React 19.3.0, Tailwind CSS 4.3.5, radix-ui, lucide-react, class-variance-authority | MIT / MIT / MIT / MIT / ISC / Apache-2.0 | Console build. The compiled export (JavaScript/CSS bundles) ships in the wheel; the bundles carry the libraries' licence comments where the publishers include them |
| Chromium headless shell (Alpine package, tool image) | BSD-3-Clause and component licences | Built locally from signed APKs; not redistributed by SAFE |
| OWASP ZAP 2.17.0 (tool image) | Apache-2.0 | Built locally from the official release; not redistributed by SAFE |
| OpenJDK 21 JRE (tool image) | GPL-2.0 with Classpath Exception | Separate program inside the tool image; not linked with SAFE; not redistributed |
| Chrome for Testing headless shell (host, console validation only) | BSD-3-Clause and component licences | Development/test only; not shipped |
