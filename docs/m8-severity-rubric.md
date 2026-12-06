# SAFE contextual severity rubric (ADR-0047)

- **Status:** registered 2026-12-06, before any corrected severity was produced and before the independent severity set
  existed. Changing it means a new version; v1 is never edited.
- **Version:** `safe.severity-rubric.v1`
- **Standard:** FIRST CVSS v4.0 base metrics. Scores come only from SAFE's calculator over the pinned FIRST tables
  (`first-cvss-v4-tables`, `src/safe_framework/standards/cvss4.py`); nobody, model or person, supplies a score.

## 1. What severity means here

Severity is the consequence of exploiting the weakness **if it is real as described and cited**. It is not confidence.

- A weakness is never rated lower because its evidence is incomplete, unconfirmed or only suspected. Uncertainty
  belongs to the evidence class (`suspected`, `source_supported`, ...) and to the challenge verdict, never to severity.
- A weakness is never rated higher because it is confirmed. Confirmation changes the evidence class only.
- Severity describes the weakness at its cited location, not the worst thing the application could suffer overall.

## 2. Deployment and threat assumptions (used unless the material shows otherwise)

1. The application is deployed as its own code, configuration and documentation describe (ports, bind addresses,
   debug settings, documented audience).
2. If the material does not say who can reach it, a network service is reachable over the network by the users it
   is built for. An internal or administrative component counts as reachable by whoever the material says reaches it.
3. Only protections visible in the material exist. Do not assume a WAF, a proxy, network isolation or monitoring.
4. Attackers are external unless the weakness needs an account; then they hold the least privileged account that
   suffices.
5. Data handled by the application is as sensitive as its own code and documentation indicate. Credentials, session
   or access tokens, signing keys and password hashes are always security-critical.

## 3. Base metrics

Each metric takes the value that fits the most serious **realistic** exploitation path.

| Metric | Values | Question |
|---|---|---|
| AV attack vector | N network, A adjacent, L local, P physical | How does the attacker reach the vulnerable component? N if over the network (including through a browser or a message the application receives); L if the attacker needs a local account, a local file or a process on the host, or must persuade a local user |
| AC attack complexity | L low, H high | Must the attacker defeat a security-enhancing condition they do not control and cannot bypass with knowledge alone (for example address-space randomization, a secret they must first obtain)? H only then |
| AT attack requirements | N none, P present | Does success depend on deployment or execution conditions outside the attacker's control (winning a race, a non-default configuration, a man-in-the-middle position, a victim's specific state)? |
| PR privileges required | N none, L low, H high | What account must the attacker hold before exploiting? L for any ordinary authenticated user; H for administrative or operator rights |
| UI user interaction | N none, P passive, A active | Must a different human take part (P: an ordinary action such as following a link or visiting a page; A: a deliberate action such as entering data or approving a prompt)? |
| VC / VI / VA | H high, L low, N none | Impact on the confidentiality, integrity, availability of the vulnerable system (the application and its own data). H: the attacker obtains all or security-critical data, can change any or security-critical data or behaviour, or can deny service completely or persistently. L: limited, partial or not attacker-controlled impact |
| SC / SI / SA | H high, L low, N none | Impact on subsequent systems beyond the vulnerable system: other services, the host, other users' browsers or accounts, downstream consumers |

## 4. Score and level

SAFE builds `CVSS:4.0/AV:../AC:../AT:../PR:../UI:../VC:../VI:../VA:../SC:../SI:../SA:..` from the eleven values and
scores it with the FIRST v4.0 method (threat and environmental metrics not set). Level:

| Score | SAFE severity |
|---|---|
| 0.0 | info |
| 0.1–3.9 | low |
| 4.0–6.9 | medium |
| 7.0–8.9 | high |
| 9.0–10.0 | critical |

This vector is SAFE's internal severity derivation. It is never reported as a CVSS score of a published vulnerability
and never fills the `cvss` field of a finding (that field stays reserved for publisher-supplied vectors).

## 5. Traceability (what SAFE keeps)

For every AI finding SAFE keeps, separately: the reviewer's proposed severity (unchanged), the rubric assessment
(eleven metric values, the assessor model, its rationale, the SAFE-built vector, SAFE's score and level, or the reason
no assessment exists), and the final severity with its source (`rubric` or `proposed`). Scanner severities are never
changed. The final severity of a finding is the rubric level when a valid assessment exists, otherwise the proposed
severity.
