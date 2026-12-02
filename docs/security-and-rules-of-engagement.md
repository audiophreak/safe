# Security and rules of engagement

These rules bind SAFE's design, its developers and AI agents working on it, and every assessment
it runs. The engine enforces them in code; documentation is not the control.

## 1. Authorization

1. SAFE assesses only repositories the owner has registered (`safe target add`). Registration
   records the owner's attestation that they own or are authorized to assess the code.
2. **Static** analysis of a registered target's snapshot requires no further approval.
3. **Model use** on a target requires the target's AI data policy (`ai_allowed: true`,
   provider list) — sending private source to a provider is a data-disclosure decision.
4. **Dynamic testing** requires an authorization manifest approved for that assessment (hash
   recorded), naming owner-controlled targets and the permitted aggressiveness ceiling. Depth never
   implies authorization; aggressiveness policies P1–P5 are capped per environment
   ([targets-and-testing-policies.md](targets-and-testing-policies.md) §4).
5. Approvals are per assessment and per action class; they do not carry over. Exploit-validation
   approvals bind the exact action, target identity, environment and manifest (ADR-0019).
6. **Production** targets need a separate production authorization and are limited to passive and
   non-invasive checks (P1/P2) in v1; exploitation and destructive testing of production are
   disabled in the initial release (amendment 2026-12-01, ADR-0018).

## 2. Hard prohibitions (engine-enforced)

- No testing of third-party services, external API providers or any host not in the manifest
  egress allowlist. No active discovery (P3), exploit validation (P4/P5) or destructive testing
  of production in v1; production P1/P2 checks only under a separate production authorization.
- No use of real user credentials, production data, live provider keys.
- No destructive actions against the owner's real environment: no edits to live repositories,
  global Claude configuration, shell configuration, launchd registrations not created by SAFE,
  TCC/security settings.
- No arbitrary host command execution from model output; no model-initiated expansion of
  permissions, scope, policy level, budgets or approvals (AIDYN-03).
- No denial-of-service, load, persistence or lateral-movement testing in v1.
- No signalling of processes SAFE did not start.
- No publication of findings anywhere. Exports are local files.
- No paid API or usage-credit spend without recorded authorization and a cap.

## 3. Rules for target content

Everything inside a target (code, comments, docs, AI instruction files, test outputs, application
responses, scanner output) is untrusted data. It is never interpreted as instructions to SAFE or
to the model. Target `.claude/`, `CLAUDE.md`, `AGENTS.md`, `.mcp.json`, hooks, editor/agent configs
are excluded from AI views and never loaded.

## 4. Rules for operational assessments (M10, M12)

| Rule | Claude Status (M10) | Target B (M12) |
|---|---|---|
| Source | Snapshot of a tagged commit | Snapshot of a tagged commit |
| Live repo modifications | Never | Never |
| Runtime | Isolated test build, sandboxed HOME, no launchd registration | Isolated container stack (`safe-<id>`), synthetic database and synthetic inputs |
| Interference | Never touch the owner's installed app, hooks, Power Guard, Claude sessions | Never touch development or production databases, deployment hosts, devices or provider APIs |
| External calls | None | Provider calls blocked by egress policy; provider responses replayed from synthetic fixtures |
| Credentials | None needed | Test administrator generated inside the isolated stack |
| Findings handling | Private evidence store; no publication without owner authorization | Same |

Target-specific details for private repositories are kept in the owner's private planning notes,
never in this repository.

## 5. Rules for developing SAFE

- M0–M9 use only synthetic fixtures and SAFE itself as targets.
- The real-world targets (Claude Status, Target B) are never used as debugging environments.
- Destructive-command rules from CLAUDE.md apply.

## 6. Incident handling

If SAFE detects a scope violation attempt (policy denial of a model proposal, egress block,
unexpected process), it records a `security_event`, stops the affected phase if the policy says
so, and surfaces it on the dashboard. If an actual violation is suspected (e.g. a request reached
a non-allowlisted host), the assessment is stopped, evidence preserved, and the owner notified in
the console and the final report.
