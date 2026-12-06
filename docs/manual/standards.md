# Standards

SAFE verifies against versioned standards catalogs taken from official, machine-readable sources. Requirement text
is never invented or paraphrased by SAFE.

## Catalogs

| Catalog | Version | Licence | Use |
|---|---|---|---|
| OWASP ASVS | 5.0.0 | CC BY-SA 4.0 | Requirement-level coverage; AI findings are mapped to ASVS requirements |
| MITRE CWE | 5.0 | CWE Terms of Use | CWE validation of findings |
| MITRE CWE Top 25 | 2025 | CWE Terms of Use | Reporting |
| FIRST CVSS v4.0 reference tables | 4.0 | BSD-2-Clause | CVSS v4.0 scoring (`safe standards cvss`); the AI severity rubric |
| OWASP Top 10 | 2025 | CC BY-SA 4.0 | Categorization and reporting |
| OWASP API Security Top 10 | 2023 | CC BY-SA 4.0 | Categorization and reporting |
| OWASP WSTG | 4.2 | CC BY-SA 4.0 | Test references |
| OWASP MASVS | 2.1.0 | CC BY-SA 4.0 | Reference |
| SAFE macOS native baseline | 1.2.1 | Apache-2.0 | SAFE-authored control set for native macOS apps |
| SAFE shell and LaunchAgent baseline | 1.2.1 | Apache-2.0 | SAFE-authored control set |

## Importing and verifying

```bash
safe standards list                                   # descriptors and imported versions
safe standards import owasp-asvs --fetch              # download, verify the pinned SHA-256, normalize
safe standards import owasp-asvs --from-file ~/Downloads/asvs.csv   # offline, same verification
safe standards import safe-macos-native-baseline --builtin
safe standards verify                                 # re-hash every installed catalog
safe standards licences                               # licence and attribution terms
```

- **Descriptors.** Each descriptor shipped with SAFE names the official URL, version, publication status, expected
  SHA-256, licence and parser. An artifact with a different hash is refused.
- **Immutability.** An imported catalog version is never modified; updates create a new version.
- **Pinning.** Assessments pin catalog versions with `safe assess --catalog ID[@VERSION]`, and a historical
  assessment always uses its pinned versions.

## Coverage, applicability and exclusions

```bash
safe standards profiles                                   # SAFE applicability profiles
safe standards coverage asm_… --catalog owasp-asvs --format csv --output coverage.csv
safe standards exclude asm_… owasp-asvs V5.1.1 --justification "The application accepts no file uploads."
safe standards uncertain asm_… owasp-asvs V8.2.1 --reason "Authorization model not yet documented."
```

See [Coverage](coverage.md) for what the states mean.

## Scoring and classification

```bash
safe standards cvss "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
safe standards cwe CWE-79
```

CVSS v4.0 is scored with the imported FIRST reference tables. SAFE's implementation was compared independently
against FIRST's reference calculator. A finding carries a CVSS score only from a publisher's vector (for example an
advisory); SAFE never invents one.

## Honesty statement for native macOS applications

There is no OWASP standard specifically for native macOS desktop applications. SAFE's macOS baselines are
SAFE-authored control sets that cite Apple Platform Security, Apple developer documentation, CWE, relevant ASVS
requirements and adapted MASVS controls. Reports label them as SAFE-authored and never imply ASVS or MASVS
conformance for a native macOS application.
