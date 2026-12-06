# M8 Stage D: bounded live evaluation of the grounded ASVS mapping

- **Status:** **executed** 2026-12-06 under the owner's authorization of manifest `m8-stage-d-manifest-v1`,
  sha256 `e69f48f61f98bd2c465b4af26f3b5fa7e2a58c6da0f21e9d5cf5b9623349b7ec` (pinned by `tests/test_m8_stage_d.py`).
  Results: docs/m8-stage-d-results.md.
- **Rules:** docs/m8-asvs-mapping-evaluation-plan.md, registered before the independent set was read and before any
  response was collected.
- **Design:** ADR-0046.
- **Root cause:** docs/m8-asvs-root-cause.md.

## Sessions (in order; nothing is retried)

| # | Session | Set | Purpose |
|---|---|---|---|
| 1 (pilot) | `svc-beta` Deep, new session on the Stage C static assessment | A: regression (corpus v1, frozen ids) | Validates the challenge v2 path live; measures regression on the six Stage C misses. Not independent |
| 2 | `svc-eta` Deep (Flask) | B: independent | Grounded mapping accuracy, completeness, incorrect and unsupported mappings; final severity; recall |
| 3 | `svc-theta` Deep (Express) | B: independent | as above |
| 4 | `svc-iota` Deep (FastAPI) | B: independent | as above |

`svc-gamma` is not repeated: the worst case of five sessions would not fit the USD 29.03 left. svc-beta carried all six
misses.

## Credits (cumulative ceiling)

| Figure | USD |
|---|---|
| Cumulative ceiling (unchanged, first authorized 2026-12-05T16:23:41Z) | 40.00 |
| Recorded by SAFE since then (Stage C; the Console is authoritative) | 10.97 |
| Left | 29.03 |
| Stage D expected (Stage C figures, plus candidate text in the challenges) | about 10.50 |
| Stage D worst case (12 Fable 5.2 × 1.50 + 10 Opus 5.5 × 0.75 reservations; at most 22 requests reach inference) | 25.50 |
| Additional expenditure | **0** |

SAFE enforces the following before every request:
- it reserves the request's upper bound against the cumulative ceiling, counting all consumption since 16:23:41Z
  (ADR-0046);
- it requires the Console verification to be at most 72 hours old (verified 2026-12-05T16:21:54Z, so valid until
  **2026-12-08T16:21Z**);
- it requires the authorization to be at most 7 days old;
- it allows no retries.

The pilot stops the run when any of these holds:
- an answer was truncated, refused or answered by another model;
- usage is missing or anomalous;
- no finding reached the challenge, or no grounded mapping was recorded;
- the projection exceeds what is left.

## Owner step (one action)

```bash
bash ~/Claude/safe-m8-stage-d-authorize.sh
```

The script shows the manifest, the cumulative figures and the exact phrase to type (`AUTHORIZE 40.00 e69f48f61f98`).
It records the authorization and runs the offline preflight. It sends nothing.

If the Console verification has expired by then (after 2026-12-08T16:21Z), the script refuses. Then run it with
`--verify` and type what the Console Billing page shows.

The run itself (`bash ~/Claude/safe-m8-stage-d.sh`) is automated.

## Freeze record

| Input | sha256 |
|---|---|
| Mapping implementation (commit `e269a48`): `src/safe_framework/standards/mapping.py` | bound in the manifest |
| Evaluation plan `docs/m8-asvs-mapping-evaluation-plan.md` | bound in the manifest |
| Prompts `safe.challenge.v2`, `safe.ai_review.v2`, `safe.architecture.v1`, `safe.threat_model.v1` | bound in the manifest |
| Independent set data `tests/fixtures/ai_eval_asvs_independent_v1.json` | `239d96fa…` before the line-list re-encoding; current value in the manifest (`independent_set.data_sha256`) |
| Independent ground truth (36 items: 30 applicable, 3 not applicable, 3 ambiguous) | `5acaf3ce…` |

The ground truth, the blind review and the reconciled review are unchanged by the re-encoding, which only stores file
texts as lists of lines.

## Independence, stated plainly

- **Set A:** not independent. The implementer knows the missed items.
- **Set B:**
  - Authored by an agent that saw neither SAFE's code nor corpus v1, after the rules were registered.
  - Reviewed by a separate agent: a blind mapping first, then reconciliation.
  - The implementer read it only after the mapping implementation was committed (`e269a48`).
  - **Limitation:** both agents are language models of one family (Claude Sonnet 5.5). The blind mapping matched the
    author's on 33 of 36 items (applicability on 35 of 36). That shows a coherent set, not agreement between
    independent humans. The owner may review the
    frozen set (`tests/ai_eval_asvs_independent_v1.py`).
