# ADR-0036: Held-out detection evaluation and verified (fail-closed) scanner containment

- **Status:** Accepted for M8
- **Date:** 2026-12-03
- **Relates to:** validation-strategy §3, ADR-0020, AC-M8-01/03

## Decision

1. **Held-out set.** Detection effectiveness is measured on a held-out fixture set (`tests/heldout_fixtures.py`)
   that was authored after the rule sets were frozen. Its ground truth is independent and located by markers.
   - Metrics: TP, FP, FN, precision, recall and unsupported, reported by category and methodology.
   - Misses are reported, never fixed by tuning rules to the set.
   - Scanner, dynamic and model results are reported separately.
   - Real-model metrics stay **outstanding** until inference is authorized.
   - Known-fixture detection is not presented as general effectiveness.
2. **Containment is verified.** The presence of `sandbox-exec` is no longer treated as containment. An
   enforcement probe runs once per process and disables scanners unless writes, reads and network outside
   the profile are all denied. This applies on both the controller and the worker side.
3. **Fault campaigns** run against the real engine:
   - failure/recovery: 131 scenarios;
   - authorization: 8,960 decisions;
   - gate properties: 2,000 combinations.

   Each uses an oracle written from the requirements.

## Consequences

An unsupported or non-enforcing environment fails closed with a reason, and the capability is reported
NOT TESTED. The evaluation JSON is written to the validation log directory, never to the repository.
