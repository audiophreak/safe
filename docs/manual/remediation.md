# Remediation verification

A fix is verified only by **re-test evidence on a changed version**. A model no longer reporting a problem is never
verification.

## Workflow

1. **Claim the fix** on the original assessment:

   ```bash
   safe findings disposition asm_old static:<fingerprint> fix_claimed --reason "Parameterized the query in orders.py."
   safe remediation list
   ```

   This opens a remediation record (`rem_…`).
2. **Commit the fix** and assess the changed version, with at least the discipline that found the problem:

   ```bash
   safe assess example-app --static --wait
   ```

3. **Verify** the claim against the later assessment:

   ```bash
   safe remediation verify rem_… --with asm_new
   ```

## Outcomes

| Result | When |
|---|---|
| `fixed_verified` | All of these hold: the later assessment is of the same target, non-simulated and completed; it assessed a **changed** version; the finding is absent there; and the deterministic tool that found it ran successfully there, or a runtime validation refuted it |
| `still_present` | The finding is still reported on the later version |
| `inconclusive` | Any other case: the same version, the tool did not run or failed, the assessment was incomplete, or the finding came only from AI and cannot be re-tested deterministically |

A verified fix applies to the later version, not to the version originally assessed. Every step is recorded in the
governance audit chain and shown in reports and on the console's Risk & remediation page.

## AI findings and remediation

AI finding inventories vary between runs, so an AI finding missing from a later run is **not** evidence of a fix,
and a new one is not evidence of a regression. Verify fixes for AI-reported problems with a deterministic check, a
runtime validation, or your own review and tests.
