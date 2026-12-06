# M8 AI consistency (AC-M8-01, closure matrix row 7): disposition

- **Date:** 2026-12-06.
- **Requirement (validation-strategy §3, unchanged):** "AI consistency (3 Deep runs, same config): Jaccard of
  confirmed sets ≥ 0.8".
- **Owner position (2026-12-06):** the correction to the confirmed-finding metric is acknowledged. The figures below
  are preserved; no easier metric may be substituted; the requirement may not be waived, weakened or redefined
  silently.

## 1. Preserved record (Stage C, `svc-beta` Deep ×3, Fable 5.2, review prompt v2)

| Figure | Value | Standing |
|---|---|---|
| Jaccard of confirmed sets (the approved metric) | undefined: 0 confirmed findings in every run | **INSUFFICIENT EVIDENCE** |
| Ground-truth item Jaccard | **1.0** (3 pairs) | registered by the implementer on 2026-12-04, before the runs; not an owner-approved substitute |
| Supported-finding Jaccard (engine-supported AI findings; path, 5-line bucket, CWE) | **0.505** | closest analogue for AI output |

The Stage C runs were static (no runtime replica of `svc-beta`), and SAFE never confirms AI findings, so no run could
have a confirmed set.

## 2. Two different properties

| Property | What varies | Measured by | Result |
|---|---|---|---|
| **A. AI reasoning and supported-finding reproducibility** | the model's output: which weaknesses it reports, how it splits them, which CWE and lines | item Jaccard; supported-finding Jaccard | 1.0 and **0.505** (Stage C) |
| **B. End-to-end confirmed-vulnerability reproducibility** | the set of `source_confirmed` and `runtime_confirmed` findings, the only findings that drive gates | Jaccard of confirmed sets (the approved metric) | **1.0** over 3 identical-configuration runs (§3) |

Property A says the same real weaknesses are found in every run, but the inventory of AI findings is not stable: run-
to-run diffs of AI findings are noisy and AI findings must not be used as a baseline. That is a documented limitation
(docs/known-limitations.md), not an acceptance metric.

Property B is what the requirement measures. Its rationale ("bounded nondeterminism") concerns the findings that
gates rely on.

## 3. Can the approved metric be measured without paid inference? Yes, with one stated condition

**Architectural invariant (v1).** No real-model output can create, upgrade or select a confirmed finding:

- confirmed statuses are written only by deterministic engine code (sandboxed static checks, the runtime loop);
- the AI package never names or writes a confirmed status;
- the runtime proposal loop uses deterministic synthetic providers only and imports no model client (real models stay
  disabled there, D3/D5);
- the runtime loop never reads AI findings (only post-confirmation correlation attaches runtime evidence to them);
- no model status maps to a confirmed evidence class.

`tests/test_m8_confirmed_invariant.py` enforces each point; the existing `test_status_mapping_never_upgrades_model_
output` and `test_policy_refuses_model_agreement_as_establishment` cover the reporting side.

Consequence: the confirmed set of a Deep run equals the confirmed set of SAFE's deterministic confirmation path on the
same snapshot, whatever the model answers. It can be measured by repeating that path, which costs no inference.

**Measurement** (`tools/m8_confirmed_consistency.py`; offline; reads existing validation results): the independently
authored runtime held-out v4 set, evaluated by three consolidated validation runs whose confirmation path (runtime,
dynamic, scanners, engine, store, supervision and the v4 harness) is identical, checked by git object ids:

| Mode | Runs | Pairs | Confirmed per run | Jaccard (min / mean) | Result |
|---|---|---|---|---|---|
| declaration-assisted (acceptance mode, ADR-0043) | 3 | 3 | 17, 17, 17 | 1.0 / 1.0 | ≥ 0.8 |
| autonomous | 3 | 3 | 10, 10, 10 | 1.0 / 1.0 | ≥ 0.8 |

Static deterministic reproducibility (identical normalized findings) is MET separately (row 8).

**Condition, stated plainly.** These runs contain no real-model phases. They bound AI-enabled Deep runs only through
the invariant above. A literal measurement (three AI-enabled Deep runs on a runtime-capable target) needs paid
inference outside the Stage D manifest and was not performed. If real-model runtime proposals are enabled later, the
invariant test fails and this measurement no longer applies.

## 4. Recommended acceptance methodology

1. Keep the approved metric: the Jaccard of confirmed sets, threshold 0.8, three identical-configuration runs, the
   empty-set guard.
2. Measure it where confirmed sets exist: on the runtime held-out set, by repeating the confirmation path. Re-measure
   at every consolidated validation (the v6 validation adds a fourth run).
3. Accept the bound for AI-enabled Deep runs only together with the invariant tests. Any change that lets model
   output reach confirmation voids the bound.
4. Report property A beside it, never as the verdict.

## 5. Status and remaining deficiency

- **Approved metric, measured on SAFE's confirmation path:** 1.0, meets the threshold. Measured without model calls.
- **Literal form (three AI-enabled Deep runs with confirmed sets):** not measured. It stays **INSUFFICIENT EVIDENCE**
  until the owner either accepts the invariant-based measurement as satisfying the requirement or authorizes a bounded
  literal measurement.
- **Material deficiency that remains whichever way the owner decides:** AI finding inventories are not reproducible
  (supported-finding Jaccard 0.505). This affects users who compare AI findings between runs. It does not affect
  gates, which never rely on AI findings.

## 6. Owner decision (2026-12-06)

The owner accepted the invariant-based measurement of confirmed-finding consistency as satisfying the v1.0
requirement, **conditional** on the architectural invariant (model output cannot create, upgrade or select confirmed
findings; tests/test_m8_confirmed_invariant.py). Preserved: the literal AI-enabled measurement remains unperformed;
supported-finding Jaccard 0.505; item Jaccard 1.0. AI finding inventories are not represented as reproducible; the
consequence for longitudinal comparisons is in docs/known-limitations.md. AI finding normalization and
reproducibility are post-v1.0 backlog (docs/milestone-roadmap.md). Closure row 7: **MET, CONDITIONAL**.
