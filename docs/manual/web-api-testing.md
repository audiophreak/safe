# Web and API testing

Web and API testing in SAFE 1.1.0 combines static analysis of the application's code with dynamic checks against an
isolated replica ([Dynamic testing](dynamic-testing.md)). It never touches a deployed web application.

## Static (every web application)

- **SAST.** Semgrep community and SAFE rules for injection, XSS, SSRF, path traversal, open redirects,
  deserialization, weak cryptography and insecure configuration (JavaScript/TypeScript, Python and others the rules
  cover); Bandit for Python.
- **Dependencies.** Known-vulnerable packages from the lockfiles (OSV offline databases).
- **Secrets.** Secrets in the tree and in Git history.
- **AI review (optional).** The review maps its findings to OWASP ASVS 5.0.0 requirements with **grounded
  mapping**: SAFE retrieves candidate requirements from the imported catalog, and the model must cite the exact
  requirement text it relies on; unsupported selections are rejected. ASVS requirements are still reported
  `NOT TESTED` unless verified ([Coverage](coverage.md)).

## Dynamic (isolated replicas only)

Operations are typed and bounded, and each passes the policy enforcement point at the effective policy level.

| Area | Examples |
|---|---|
| HTTP | Requests against the replica's declared endpoints with synthetic identities; no redirects off the replica |
| Access control | Cross-identity access to another synthetic user's object (IDOR), missing authorization on admin routes |
| Input handling | Reflected-input and injection probes on declared parameters, redirect handling |
| Server-side requests | SSRF probes against SAFE's internal canary substitute, never a real host |
| Browser (optional) | SAFE's containerized headless Chromium, driven over CDP: navigation, DOM and console observation, cookie and CSP inspection |
| OWASP ZAP (optional) | SAFE-managed ZAP image: passive scanning of proxied replica traffic and scoped active rules within the policy |
| HTTPS replicas | A disposable per-environment test CA with explicit trust and a pinned leaf certificate |

## What is out of scope in 1.1.0

- Testing a deployed staging or production site beyond passive, non-invasive (P1/P2) checks under a production
  authorization; exploitation of production is disabled.
- Denial-of-service, load, fuzzing campaigns, persistence and lateral movement.
- Third-party services and external APIs. Dependencies are replaced by synthetic substitutes.
- Applications whose replica cannot be built on the allowlisted base image ([Dynamic testing](dynamic-testing.md)).
