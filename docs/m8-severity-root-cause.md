# M8 severity: root cause of the independent result (closure row 4)

- **Date:** 2026-12-06. Offline analysis: no model calls through SAFE, no API credits.
- **Measurement analysed (preserved unchanged):** Stage D, set B (`asvs-independent-v1`). SAFE's final
  evidence-supported severity agreed with the set author exactly on **16/34 (47.1 %)** and within one level on
  **34/34**. Thresholds: 70 % and 95 %.
- **Inputs:**
  - the stored Stage D evaluation and a read-only copy of the Stage C/D database;
  - the set B fixture;
  - one blind diagnostic assessment (below).

## 1. Method

1. **Item-level trace.** For each of the 34 attributed items:
   - the author's severity;
   - SAFE's final severity and its source;
   - the reviewer's proposed severity and confidence;
   - the scanner severity (one-to-one attribution).
2. **Attribution check.** Each attributed finding's title and location were compared with the item.
3. **Blind diagnostic assessment.**
   - A context-isolated agent (Claude Sonnet 5.5) read only the three set B services, the item locations and
     descriptions, and the registered rubric (docs/m8-severity-rubric.md).
   - It never saw the author's or SAFE's severities. It answered the eleven CVSS v4.0 base metrics per item.
   - SAFE's calculator scored the vectors with the official FIRST tables.
   - This is a third view for diagnosis only. It is not a new reference: it was produced after the results were
     known and by one agent.

## 2. Findings

| Question | Result |
|---|---|
| Where did SAFE's final severity come from? | All 34: the review model's `proposed_severity` (AI findings outranked the scanners in evidence class). SAFE gave the model **no severity rubric**, no deployment or threat assumptions, and no definition separating severity from confidence. The prompt says findings are "recorded as suspected" |
| Finding attribution or scoring defect? | **None found.** Each attributed finding is the item's weakness at the item's location; no item was scored against a neighbouring finding |
| Scanner versus AI | Scanners rated 11 of the items. They agreed with SAFE's final severity on 6 and with the author on **1**. The scanners share the lower scale, so they did not cause the gap, and correcting toward them would not help |
| Evidence confidence versus severity | The reviewer's medium-confidence findings were rated low 7, medium 5, high 1; its high-confidence findings low 2, medium 8, high 12, critical 1. Lower confidence goes with lower severity. This **indicates conflation**; it does not prove it (the weaknesses may also differ) |
| Reference reliability | The blind rubric assessment matched the author exactly on only **12/34** (32/34 within one level). The set B severities were never reviewed by anyone, and the author recorded no vector or rationale. Exact agreement with them is a noisy target |

### The 18 disagreements, by the blind view

| Blind view sides with | Items (author / SAFE / blind) | Reading |
|---|---|---|
| **SAFE** (10) | `eta-01` SQL injection (c/h/h), `eta-06` open redirect (m/l/l), `eta-11` password in log (m/h/h), `theta-05` prototype pollution (h/m/m), `theta-06` missing role check (h/m/m), `theta-11` TLS verification off (h/m/m), `iota-04` audience check off (m/l/l), `iota-05` AES-ECB (h/m/m), `iota-08` environment dump (h/c/c), `iota-10` password hash in response (m/l/l) | the author's level is not supported by the rubric: a **reference scale difference** or an **unsubstantiated reference assumption** |
| **the author** (5) | `eta-04` IDOR (h/m/h), `theta-01` OS command injection (c/h/c), `theta-08` unvalidated stock delta (m/l/m), `theta-09` bearer token in log (h/m/h), `iota-06` non-expiring share links (m/l/m) | **genuine SAFE under-rating** |
| neither (3) | `theta-04` reflective CORS with credentials (h/m/l), `theta-10` token in query string (m/l/h), `iota-02` unbounded upload (m/l/h) | genuinely uncertain items; SAFE lowest in 2 |

## 3. The classes the owner named

- **Authorization:**
  - `eta-04` (IDOR on booking details) is a genuine under-rating.
  - `theta-06` (missing role check on a write route): the blind view agrees with SAFE (medium).
  - `eta-05` and `iota-07` matched the author (high).
  - The under-rated case fits the missing rubric: the model did not treat cross-account data access by any logged-in
    user as high confidentiality impact.
- **Open redirect:**
  - The author said medium; SAFE and the blind view said low.
  - Under the rubric, an unauthenticated redirect with passive victim interaction and limited impact on subsequent
    systems (the victim's browser) usually scores medium (`AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N` is
    5.3). The blind view's low rests on `AC:H`, which the rubric does not support for this case. So the item is a
    plausible SAFE under-rating, but not a clear one.
- **Prototype pollution:**
  - The author said high; SAFE and the blind view said medium.
  - The consequence depends on what reads the polluted properties, which the cited material does not settle.
  - This is a context question, not a scale constant.

## 4. Root cause

1. **Primary: no severity methodology.** SAFE published the reviewer's free label as its final severity. Without a
   rubric or stated assumptions, the label drifts toward "how sure am I" and toward a conservative scale. The drift is
   most visible in data-exposure, authorization and availability cases.
2. **Contributing: reference reliability.** The set B severities are the author's unreviewed labels without vectors.
   More than half of the disagreements are not supported by a rubric reading. Measured exact agreement therefore mixes
   SAFE's error with reference noise.
3. **Not causes:** finding attribution, the scorer, and scanner severities.

## 5. Consequences for the remediation

- **Fix the methodology, not the levels.**
  - A registered CVSS v4.0 rubric with stated assumptions, answered per finding and scored by SAFE (ADR-0047).
  - No class-specific adjustment, no blanket increase, nothing tuned to these 18 items.
- **Measure against reliable references.**
  - A new independently authored set with reference vectors and rationales (not bare labels) and a blind second
    reviewer.
  - Disputed items are identified before any result exists and go to the owner's checkpoint
    (docs/m8-severity-evaluation-plan.md).
- **Keep the set B measurement unchanged.** The 16/34 stays the record. It is not rescored with the blind view.
