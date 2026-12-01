# Security policy

SAFE is security tooling that reads untrusted source code, runs scanners, drives AI models and
performs active tests. Vulnerabilities in SAFE itself can therefore affect the machine that runs
it and the applications it assesses. We take reports seriously.

## Supported versions

| Version | Supported |
|---|---|
| 0.x (pre-release, design stage) | No released software yet; reports on the design are welcome |
| 1.x (after v1.0.0) | Latest minor release receives security fixes |

## Reporting a vulnerability

- **Do not open a public issue** for a suspected vulnerability.
- Use GitHub's private vulnerability reporting for this repository ("Report a vulnerability"
  under the Security tab) once the repository is published.
- Include: affected version/commit, configuration, reproduction steps, impact, and whether the
  issue requires a malicious target repository, a malicious website, a local attacker or a
  malicious model response.
- Please do not include real secrets or third-party private data in reports.

We aim to acknowledge reports within 7 days and to agree a disclosure timeline (normally no more
than 90 days) with the reporter. Credit is given unless you ask otherwise.

## Scope

In scope:

- Escape from target isolation, path containment or symlink protections.
- Prompt-injection or malicious-repository content causing SAFE to take actions outside the
  authorized scope (extra tools, extra hosts, host command execution).
- Local service exposure: DNS rebinding, CSRF, Origin/Host bypass, unauthenticated API or event
  stream access, session token leakage.
- Process supervision flaws that could signal processes SAFE does not own.
- Report rendering flaws (script injection through findings or evidence).
- Secret leakage into logs, reports, exports or AI provider requests.
- Supply-chain weaknesses in SAFE's build and release pipeline.

Out of scope:

- Vulnerabilities in third-party scanners or models themselves (report them upstream; we will
  help coordinate if SAFE's integration amplifies them).
- Findings SAFE produces about other software. SAFE's users own and must handle those
  responsibly; SAFE never publishes findings.

## Safe use

SAFE must only be used against applications you own or are explicitly authorized to test. Active
testing requires an authorization manifest that names isolated, owner-controlled targets. See
[docs/security-and-rules-of-engagement.md](docs/security-and-rules-of-engagement.md).
