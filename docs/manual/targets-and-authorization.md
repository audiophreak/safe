# Targets and authorization

SAFE assesses only what you have registered and attested, and it tests running software only when an authorization
manifest names it. The engine enforces these rules in code; the documentation is not the control.

!!! danger "Only assess what you own or are authorized to assess"
    Registering a target records **your attestation** that you own the code or have permission to assess it. Dynamic
    testing additionally needs a written authorization manifest. SAFE never tests third-party services, external
    APIs or any host not named in a manifest.

## Registering a target

```bash
safe target add ~/Projects/example-app --name example-app --attest
safe target list
safe target show example-app
safe target remove example-app     # unregisters; history is kept and the repository is never touched
```

| Kind (`--kind`) | What SAFE assesses |
|---|---|
| `source_repository` (default) | The committed tree of a local Git repository at `HEAD` (or `safe assess --ref`) |
| `git_revision` | A pinned tag, branch or commit (`--ref`) |
| `artifact` | A local build artifact |
| `container_image` | An OCI image layout on disk (`--image-ref` names the tag inside it) |

SAFE never modifies a target. Each assessment starts from a **snapshot**: a copy of the committed tree, hashed and
stored as evidence. Uncommitted changes are not assessed. A target whose identity changes between snapshots is
detected, and resuming with a changed snapshot needs `safe resume --revalidate`.

## AI disclosure policy (per target)

AI phases see target content only if you allow it, per target:

```bash
safe ai policy show example-app
safe ai policy set example-app --mode authorized_private_code --authorized-by "your name" --authorized-at 2026-12-06T12:00:00Z
```

| Mode | Meaning |
|---|---|
| `disabled` (default) | No AI phase may see the target |
| `public_code` | The code is public; it may be disclosed to an enabled provider |
| `authorized_private_code` | Private code you authorize to disclose to an enabled provider |
| `redacted_evidence_only` | Only redacted evidence, not source files |

`--retention zero_data_retention` refuses providers or models that require data retention. `--prohibit` excludes
personal data, data files or infrastructure configuration; credentials are always excluded. `--exclude` adds path
globs. Every AI session shows exactly what it would transmit (`safe ai manifest`) and sends nothing until you
approve that exact manifest hash ([AI providers](ai-providers.md)).

Two more owner decisions are made per target (1.1.0):

```bash
safe target ai-permission example-app --allow     # you type the target name; --deny withdraws it at once
safe target context example-app --exposure local_only --authentication required --data-sensitivity internal
```

- **AI permission** (`--ai-allowed` at registration, or `ai-permission` later) decides whether any provider other
  than the offline fake may see the target; the disclosure policy above still applies on top. Withdrawing it takes
  effect before the next AI request.
- **Deployment context** is your statement of how the target runs: `exposure` (`local_only`, `adjacent`,
  `internet`), `authentication` (`none`, `required`) and `data_sensitivity` (`public` … `regulated`); `unspecified`
  by default. It only ever **lowers** contextual severities to what that deployment allows (for example a
  network-delivered weakness on a `local_only` target) and is shown beside every severity it changed. Gates keep
  using the original severity.

Both are recorded in the governance audit.

## Testing policies P1–P5

Dynamic testing is governed by an aggressiveness policy. The **effective** level is the lowest of the policy you
select, the environment's ceiling, the manifest's ceiling and the v1 production limit.

| Level | Allows |
|---|---|
| P1 | Passive observation |
| P2 | Non-invasive checks |
| P3 | Active discovery |
| P4 | Exploit validation, each action approved by you individually |
| P5 | Pre-authorized techniques under explicit manifest rules (technique classes, targets, action bound, time window, stop conditions) |

**Production targets** are limited to P1/P2 in 1.0.0, under a separate production authorization. Exploitation,
destructive testing, denial of service, load, persistence and lateral movement are never performed.

## Authorization manifests

Dynamic sessions need an authorization manifest (YAML, schema
[`authorization-manifest-v2`](https://github.com/audiophreak/safe/blob/main/schemas/authorization-manifest-v2.schema.json)).
It names:

- the scope, who authorized it and when, and its validity window (`valid_until`; SAFE enforces expiry at start and
  resume);
- the targets and environments (environment class, policy ceiling, and for isolated replicas `disposable`,
  `digest_pinned` and `synthetic_data`);
- the network destinations allowed (for anything that is not an isolated replica);
- approval defaults (expiry, maximum executions) and any P5 rules.

Its SHA-256 is recorded with the session. Approvals bind the exact action, target identity, environment and manifest,
so a changed action or manifest voids an approval. Approvals expire, can be revoked, and cannot be replayed.

## Isolation

| Class | Meaning | In 1.0.0 |
|---|---|---|
| Host sandbox | Scanners run under macOS Seatbelt (`sandbox-exec`) with no network; they fail closed if enforcement is unavailable | Used for every static scan |
| I2 container replica | A SAFE-built, digest-pinned, disposable Docker replica with synthetic data, on an internal network with no route out | Dynamic testing |
| I3 macOS VM | A disposable clone of a golden macOS VM with no network | Validated, but not available through `safe dynamic` ([Native macOS testing](macos-testing.md)) |

The full rules are in
[`security-and-rules-of-engagement.md`](https://github.com/audiophreak/safe/blob/main/docs/security-and-rules-of-engagement.md)
and [`targets-and-testing-policies.md`](https://github.com/audiophreak/safe/blob/main/docs/targets-and-testing-policies.md).
