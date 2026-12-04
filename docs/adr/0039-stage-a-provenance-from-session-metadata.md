# ADR-0039: Stage A provenance from Claude Code session metadata; refusals and deviations recorded

- **Status:** Accepted for M8 (owner request 2026-12-04: "automatically populate … any model information that can be
  reliably established"; "request only information requiring my personal confirmation")
- **Relates to:** ADR-0023 (manual workflow), ADR-0038 (Fable routing), D3/D5

## Context

Stage A round 1 showed that hand-copied operator declarations are error-prone:
- the owner entered `true` where a model identity was expected;
- one answer ran at a lower effort than requested;
- the answers shared one conversation;
- one request was stopped by a provider safety classifier.

None of these was visible in the declaration file. Claude Code already keeps a local record of each session in the
working directory where the owner answers.

## Decision

- **Evaluation tooling reads the session records.** `tools/m8_claude_metadata.py` reads Claude Code's local
  session records for the Stage A work directory only, and from them only these fields:
  - the Claude Code version and timestamps;
  - per model turn: the model, effort and stop reason, and the refusal category;
  - the file path of each tool call, to link `request-NNN.md` to `response-NNN.json`;
  - the names of the owner's slash commands (`/clear`).

  It never reads message text, prompts, tool results, settings or credential stores, and changes nothing. SAFE's
  engine does not use it.
- **The owner attests only what the records cannot show:** how they are signed in (`/status`), and that they chose
  the model. An unconfirmed sign-in is recorded as unconfirmed, never inferred.
- **The manual result format gains two declarations:**
  - `fresh_context` (`false` when earlier requests shared the conversation);
  - `refusal` (instead of `response`).

  A declared model that differs from the requested one is still refused. A different effort or a shared
  conversation is accepted and recorded as a deviation in the request record and the session limitations. A
  refusal is recorded; the request is never retried or reworded.
- **Script status and evaluation outcome are separate.** Owner scripts may print `::safe-outcome:: WORD text`.
  The runlog report then shows the script's status (`PASS` = it ran correctly) next to the outcome (`COMPLETE`,
  `INCOMPLETE`, `BLOCKED`), so a waiting evaluation is never mistaken for a finished one.

## Consequences

- Stage A results are operator-declared and *metadata-corroborated*. They remain operator-side records, not
  provider attestations, and never close adapter criteria (ADR-0038).
- Earlier, an effort declaration that differed from the request made the whole bundle be refused, while an omitted
  effort was silently accepted. Effort deviations are now visible instead of being an incentive to omit the
  declaration.
- Operators get instructions (`work/README-FIRST.md` and a checklist at the top of every request) before they
  answer anything.
