# M8 live AI validation: owner guide

**Status.**
- **Stage A** (manual Claude Code) is a supported manual workflow. Round 3 (025–034) is suspended and preserved.
- **Stage B** (automated `claude -p` on a subscription login) is deferred until permitted use is established.
- **Stage C** (official API) uses your Max plan's included API credits only, at USD 0 additional (ADR-0044). It sends
  nothing until you complete one checkpoint: `bash ~/Claude/safe-m8-api-setup.sh`.

SAFE never reads, stores or forwards your Claude subscription credentials.

## Model selection (owner decision, 2026-12-04)

| Role | Default model | Effort |
|---|---|---|
| Standard review | `claude-fable-5-2` | high |
| Deep review | `claude-fable-5-2` | high |
| Complex reasoning (Deep architecture, threat model) | `claude-fable-5-2` | xhigh |
| Challenge (independent) | `claude-opus-5-5` | high |
| Quick assessments | no AI phases (deterministic) | — |

- **Versioned identities only.** Routes must name an explicitly versioned model identity; aliases such as
  `latest` are refused. Changing a model is an explicit configuration change.
- **Requested and effective models.** SAFE records both, and refuses any substitution.
- **Retention.** Fable 5.2 is a "covered model" with required 30-day provider retention. Organizations with zero
  data retention are refused by the provider. SAFE enforces each target's retention requirement before any
  disclosure, and never sends a target with a `zero_data_retention` requirement to Fable.

## Stage A: your own Claude Code session (manual, no SAFE-initiated inference)

### 1. Check your session

In a terminal, create an empty folder for your answers, then start Claude Code there:

```bash
cd ~/SecurityAssessments/planning/m8-live-ai/stage-a/work && claude
```

In Claude Code:
- `/status` shows how you are signed in. It must be your Claude subscription (not "API key"), and no API key may
  be active. If an API key appears, quit, run `unset ANTHROPIC_API_KEY`, and check that your Claude Code
  settings define no `apiKeyHelper`.
- `/model` lets you choose **Claude Fable 5.2**. If Fable 5.2 is not offered on your plan, stop. SAFE will
  record this as a provider restriction and report the coverage limitation. Do not substitute a model.

### 2. Answer the requests

Read `work/README-FIRST.md` first; every request file also starts with a short checklist. For each
`request-NNN.md` the Stage A script lists:
1. `/clear`. Each request must be answered in a fresh conversation. Otherwise the answers are not independent,
   and SAFE records that as a deviation.
2. Choose the model and effort named at the top of the request file (`/model`, `/effort`). Challenge requests
   deliberately use **Claude Opus 5.5**.
3. Type: `Read request-NNN.md and follow its instructions exactly.` Claude reads the file and writes
   `response-NNN.json`. Approve only the read of that request file and the write of that response file.
4. If Claude refuses, or a safety classifier stops the answer, **do not reword or retry**. Go on to the next
   request; SAFE records the refusal.

You do **not** copy model names into any file.
- The script reads the model, effort, conversation context and refusals from Claude Code's own session records for
  the work directory (metadata only, ADR-0039) and writes them to `work/observed-metadata.json`.
- `work/operator.json` holds only what the records cannot show: your confirmation that `/status` showed your
  subscription sign-in, and your confirmation of the model selection.

### 3. Import and continue

```bash
bash ~/Claude/safe-m8-stage-a.sh
```

- The script checks that the fixtures are unchanged, imports your answers, records any deviations and refusals,
  and exports the next round. A Deep review needs two rounds: first architecture and review, then threat model
  and challenge.
- Its report shows `Status: PASS` when the script ran correctly. The separate `Outcome:` line says whether the
  evaluation is `COMPLETE`, or still `INCOMPLETE` and waiting for you (with a list of what is waiting).
- When every session has finished, it scores the results.
- **What Stage A shows.** These are **operator-declared** results, corroborated by the session records: they show
  what the model produced. They do not validate SAFE's automated adapters.

### Status (2026-12-04)

- **Round 1** (requests 001–010) is imported: Fable 5.2, 9 answers and 1 refusal (request 007, category "cyber").
  Recorded deviations:
  - request 001 ran at effort medium;
  - requests 002–010 shared one conversation.
- **Round 2** (requests 011–020) is exported: 4 Fable 5.2 threat models and 6 Opus 5.5 challenges.
- **Negative control v2** (`svc-epsilon`, added by owner decision): requests 021 (architecture, Fable 5.2 xhigh)
  and 022 (review, Fable 5.2 high). One more round (threat model and challenge) follows once both are imported.
- **Claude Code 2.1.33x** is supported: `@request-NNN.md` attachments and `/clear` sessions are read from the
  records, and the version is recorded per request.

## Stage C: official Anthropic API (automated; included API credits only)

One checkpoint, described step by step in docs/m8-stage-c-plan.md ("Owner checkpoint"):

1. **In the Console:**
   - read "Promotional credits" and their expiry;
   - confirm the purchased balance is 0;
   - turn auto-reload off;
   - confirm the organization is not invoiced;
   - create a dedicated workspace with a USD 45 spend limit and an API key in it.
2. **Run** `bash ~/Claude/safe-m8-api-setup.sh`. It records your verification, stores the key in your login Keychain
   at a hidden prompt, and takes your typed authorization (`AUTHORIZE 40.00 <hash prefix>`). It then runs the offline
   preflight and, if you answer yes, the automated evaluation.

**Never needed:**
- `paid_usage_authorized`: refused with included credits;
- a metered authorization above 0;
- an administrative API key;
- any change to Claude Code's own sign-in.

**To withdraw:** `uv run python tools/m8_credit_setup.py --home ~/SecurityAssessments/planning/m8-live-ai/stage-c revoke`.

## Stage B (deferred)

- **Status.** Automated `claude -p` on your subscription login stays disabled.
- **Why.** Anthropic's documentation permits signing in to the unmodified binary with your own subscription. It
  directs product automation to API keys, and does not address a local tool that runs `claude -p` for its owner.
- **What would change it.** Only a recorded owner decision, made after that question is resolved.
