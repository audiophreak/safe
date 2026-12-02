# Standards strategy

## 1. Principles

1. Requirements text comes only from official, machine-readable sources (or official documents
   when no machine-readable form exists), imported with provenance. SAFE never asks a model to
   reproduce, paraphrase-as-substitute or "fill in" requirement text.
2. Every assessment records the exact catalog versions it used (assessment manifest).
3. Drafts are never silently used in place of finals. A draft may be imported as a separate,
   labelled catalog (`status: draft`) and used only when a profile or the owner explicitly selects it.
4. Licensing is honoured: catalogs are imported at runtime into the private state directory by
   default; only catalogs whose licence permits redistribution may be vendored, and then in
   `standards/vendored/<catalog>/` with their licence and attribution.
5. Absence of findings never equals compliance (EVD-06). Coverage states are explicit.

## 2. Verified catalog baseline (checked 2026-12-01)

Verification sources are the official project pages listed. "Verified" means the version and
status were confirmed from those pages/search results on the date above; items marked
**re-verify at M2** need direct confirmation from the official repository before import.

| Standard | Version / status | Official source | Licence | Machine-readable | Use in SAFE |
|---|---|---|---|---|---|
| OWASP ASVS | **5.0.0**, stable, released 30 May 2025; 5.0.1 patch announced as next, not found published | https://github.com/OWASP/ASVS (tag `v5.0.0`), https://owasp.org/www-project-application-security-verification-standard/ | CC BY-SA 4.0 | CSV in the 5.0.0 release (JSON: re-verify at M2) | Requirement-level verification for web/API profiles; IDs cited as `v5.0.0-<ch>.<sec>.<req>` |
| OWASP Top 10 | **2025** (announced Nov 2025; final edition) | https://owasp.org/Top10/2025/ | CC BY-SA 4.0 (re-verify) | No official structured catalog known; category list | Categorisation/reporting only |
| OWASP API Security Top 10 | **2023** (released 5 Jun 2023; no newer edition found) | https://owasp.org/www-project-api-security/ | CC BY-SA 4.0 (re-verify) | Category list | API profile categorisation |
| OWASP WSTG | **v4.2** stable; v5.0 in development | https://owasp.org/www-project-web-security-testing-guide/stable/ | CC BY-SA 4.0 (re-verify) | Test IDs (WSTG-xxxx-nn) | Dynamic test procedure references |
| OWASP Cheat Sheet Series | Living document | https://cheatsheetseries.owasp.org/ | CC BY-SA 4.0 | No | Remediation guidance links (link, do not copy) |
| OWASP MASVS | **v2.1.0** (latest found) | https://github.com/OWASP/owasp-masvs | CC BY-SA 4.0 (re-verify) | YAML/JSON in repo (re-verify) | Adapted controls for native macOS/iOS where applicable — never presented as a macOS standard |
| OWASP MASTG / MASWE | MASTG **v2.0.0** (first stable of refactor, 2026), MASWE v1.0 (re-verify) | https://github.com/OWASP/mastg | CC BY-SA 4.0 (re-verify) | Yes (knowledge graph) | Test technique references for native profiles |
| MITRE CWE | Latest CWE list version at import time (record exact, e.g. 4.x) | https://cwe.mitre.org/data/downloads.html | CWE Terms of Use (free use with attribution) | XML/CSV | Weakness taxonomy for all findings |
| CWE Top 25 | **2025** (published Dec 2025) | https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html | CWE ToU | List | Coverage reporting |
| FIRST CVSS | **4.0** | https://www.first.org/cvss/v4-0/ | FIRST terms (spec free to use) | JSON schema for vectors | Scoring; vectors computed deterministically, never by the model |
| NIST SP 800-218 (SSDF) | **v1.1 final** (Feb 2022). SP 800-218 Rev. 1 (SSDF 1.2) **initial public draft** 17 Dec 2025 — draft, not used by default | https://csrc.nist.gov/pubs/sp/800/218/final ; https://csrc.nist.gov/pubs/sp/800/218/r1/ipd | US Government work | OSCAL/CSV (re-verify) | Supply-chain/process profile, framework self-governance |
| NIST IR 8397 | Final (Oct 2021) | https://csrc.nist.gov/pubs/ir/8397/final | US Government work | No | Minimum verification techniques checklist for validation strategy |
| SLSA | **v1.2** (Nov 2025; adds Source track) | https://slsa.dev/spec/v1.2/ | Community Specification License 1.0 (re-verify) | Spec | Supply-chain profile; SAFE's own release provenance target (Build L2→L3) |
| OpenSSF practices | Scorecard checks; OSPS Baseline (re-verify version) | https://github.com/ossf/scorecard ; https://baseline.openssf.org/ | Apache-2.0 | Yes | Supply-chain profile, public-repo governance |
| CIS Benchmarks | Apple macOS benchmark matching the host OS (re-verify; licence restricts redistribution) | https://www.cisecurity.org/benchmark/apple_os | CIS terms (no redistribution) | Not vendored | Host-context checks only where applicable; reference by ID |
| Apple Platform Security | Current edition (re-verify date at M2) | https://support.apple.com/guide/security/welcome/web | Apple terms | No | macOS profile rationale (link, do not copy) |
| Apple secure coding / app security docs | Current developer documentation | https://developer.apple.com/documentation/security | Apple terms | No | macOS profile rationale |
| OWASP GenAI (Top 10 for LLM Applications) | 2025 edition (re-verify) | https://genai.owasp.org/ | CC BY-SA 4.0 | List | P2 AI-enabled app profile; SAFE self-assessment of its AI usage |
| SARIF | **2.1.0** (OASIS Standard) | https://docs.oasis-open.org/sarif/sarif/v2.1.0/ | OASIS | JSON Schema | Findings interchange |
| CycloneDX | **1.7** (Oct 2025; ECMA-424 2nd ed., Dec 2025) | https://cyclonedx.org/specification/overview/ | Apache-2.0 | JSON Schema | SBOM output (primary) |
| SPDX | 2.3 widely supported; 3.0.x current (re-verify) | https://spdx.dev/ | CC BY 3.0 / community | JSON | SBOM output (secondary, optional) |

### 2.1 M2 re-verification (2026-12-02, read-only page checks)

- ASVS 5.0.0: the official CSV is in the `v5.0.0` tag at `5.0/docs_en/…_5.0.0_en.csv`; its header is
  `chapter_id,chapter_name,section_id,section_name,req_id,req_description,L`. JSON exports exist too
  (`…_en.json`, `…flat.json`).
- CWE: the downloads page shows list version 5.0, offered as `cwec_latest.xml.zip` (a mutable URL, so
  the pinned hash and version are re-recorded deliberately). The 2025 Top 25 is published as **view
  1435** (XML/CSV). That view gives membership only, with no ranks.
- CVSS v4.0: FIRST's reference calculator is `FIRSTdotorg/cvss-v4-calculator` (BSD-2-Clause). Its
  tables are in `cvss_lookup.js`, `max_composed.js` and `max_severity.js`. Example vectors with scores
  are on https://www.first.org/cvss/v4-0/examples.
- OWASP Top 10 2025 is final (`OWASP/Top10`, `2025/docs/en`). API Top 10 2023 is in
  `editions/2023/en`. The WSTG checklist JSON is on `master` (version not verified). MASVS v2.1.0 has
  controls only as Markdown at the tag (YAML on `master`).

### 2.2 Acquisition and validation (2026-12-02, owner-authorized downloads)

The owner authorized downloading the official artifacts. They were retrieved with the reviewed
fetcher (HTTPS only, per-source host allowlists re-checked on every redirect, timeouts, size caps,
atomic no-overwrite installation, no execution of downloaded content) into a private directory.
They are never committed. The private acquisition manifest records the publisher, version, URL,
revision, time, size and SHA-256 of each file, plus its Git blob id compared with GitHub's listing
at the pinned commit. Total volume: 5.45 MiB. Results:

- **ASVS 5.0.0**: the release tag is `v5.0.0_release` (commit `5cf9b03`). `v5.0.0` is a mutable
  branch. CSV, nested JSON and flat JSON agree on 345 requirements, 17 chapters and 80 sections;
  levels L1 70, L2 183, L3 92. The release asset differs only in line endings.
- **CWE 5.0** (2026-10-28): 984 weaknesses, 431 groupings (the former categories), 62 views; 67
  entries deprecated. The version-specific archive and the `latest` alias were byte-identical.
- **CWE Top 25 2025**: view 1435 (25 members, generated with CWE 5.0, no ranks).
- **FIRST CVSS v4.0**: the calculator repository has no tags. The tables and `cvss_score.js` are
  pinned at commit `c5b0d409` (2024-08-19), and SAFE's algorithm was reviewed against
  `cvss_score.js` at that commit. Of the 64 published example scores, 63 match. The 64th is a page
  error proven from FIRST's lookup table (m2-requirements-reconciliation §2.1).
- **Top 10:2025** (`OWASP/Top10@3a31f35`) and **API Top 10:2023** (`OWASP/API-Security@33cea37`):
  ten category documents each. No release tags exist.
- **WSTG 4.2**: tag `v4.2`, `checklist/checklist.json` (98 tests, 97 ids; `WSTG-INPV-13` is
  duplicated in the source).
- **MASVS 2.1.0**: release asset `OWASP_MASVS.yaml` (8 groups, 24 controls).
- No publisher offers checksums or signatures for these artifacts. A matching SHA-256 shows SAFE
  has the reviewed file. It does not by itself prove publisher authenticity.

## 3. Catalog import mechanism (M2)

```mermaid
flowchart LR
    D["standards/&lt;id&gt;.source.yaml<br/>(committed descriptor: URL, version,<br/>expected sha256, licence, status)"] --> F["safe standards import"]
    F -->|"download over HTTPS<br/>(or --from-file offline)"| V{"sha256 matches<br/>descriptor?"}
    V -- no --> X["refuse; record mismatch"]
    V -- yes --> P["parse with catalog-specific parser"]
    P --> N["normalized catalog<br/>(requirements, levels, applicability tags, mappings)"]
    N --> S[("state dir: standards/&lt;id&gt;/&lt;version&gt;/<br/>original + normalized + provenance.json")]
```

- **Descriptor (committed):** catalog ID, version, publication status (`final`/`draft`), source
  URL, expected SHA-256 of the original artifact, licence SPDX ID, attribution text, parser ID.
  Implemented in M2 as `src/safe_framework/standards/descriptors/*.yaml` (inside the package so it
  ships with SAFE). Multi-file artifacts list their components, each with its own hash, and the
  descriptor carries the composite hash.
- **Provenance record (private state):** retrieval time, final URL, HTTP metadata, hashes of
  original and normalized forms, parser version.
- **Immutability:** an imported catalog version is never modified; updates create a new version.
  Assessments pin catalog versions; re-running a historical assessment uses the pinned versions.
- **Applicability:** profiles declare which requirements apply by ID + technology tags; owner
  can mark requirements NOT APPLICABLE with a recorded justification.
- **Levels:** ASVS L1/L2/L3 retained from source; Deep defaults to L2 for web apps plus a
  profile-listed, justified L3 subset.
- **Mappings:** CWE ↔ ASVS ↔ Top 10 ↔ WSTG mappings come from official mapping data where it
  exists; SAFE-authored mappings are stored separately, versioned, marked `source: safe`, and
  reviewed (never merged into official data).

## 4. Coverage states

| State | Meaning |
|---|---|
| PASS | Positive verification evidence exists for the requirement in scope |
| FAIL | A confirmed finding or definitive evidence of non-conformance |
| PARTIALLY VERIFIED | Some aspects verified, others not; gaps listed |
| NOT TESTED | In scope but not verified (tool missing, phase failed, out of budget) |
| NOT APPLICABLE | Owner- or profile-justified exclusion with reason |

## 5. Native macOS honesty statement

There is no OWASP standard specifically for native macOS desktop applications. SAFE's macOS
profile is a **SAFE-authored control set** that cites Apple Platform Security, Apple developer
documentation, CWE, relevant ASVS requirements (e.g. for local IPC or data handling where
applicable) and adapted MASVS controls. Reports label it as such and never imply ASVS or MASVS
conformance for a native macOS app.
