# Findings and severity

Read a SAFE finding in three dimensions:

1. **Evidence class:** how strongly SAFE has established it.
2. **Severity:** how bad it would be if it is real, in context.
3. **Production applicability:** for runtime findings, how the tested replica differs from production.

Severity and evidence class are independent. A severe weakness keeps its severity while it is only suspected.

## Evidence classes

| Class | Meaning | Can block a release? |
|---|---|---|
| `runtime_confirmed` | SAFE reproduced it against a replica under an approved action | Yes (established) |
| `source_confirmed` | A SAFE deterministic check confirmed it in the snapshot | Yes (established) |
| `source_supported` | A model claim whose verified citation overlaps a deterministic scanner finding | No; withholds an unqualified GO (critical: INSUFFICIENT EVIDENCE) |
| `model_corroborated` | Another model agreed with the claim | No; as above |
| `suspected` | Scanner observation, uncorroborated model claim, or unconfirmed runtime observation | No; as above |
| `refuted` | Refuted at runtime, rejected by the challenge, or invalid evidence | Never counted |

!!! important "Model agreement is not verification"
    An AI finding, even one the independent challenge agrees with, is a **hypothesis**. It is never a confirmed
    vulnerability, and model output cannot create, upgrade or select a confirmed finding (a test enforces this).
    Only SAFE's deterministic checks and approved runtime reproductions establish findings. AI-supported findings do
    not replace professional security judgment: review them before acting.

```bash
safe findings list asm_…
safe findings export asm_… --format sarif
safe ai findings ais_…          # AI findings with their engine-assigned status
```

## Severity

Levels: `critical`, `high`, `medium`, `low`, `info`. Each finding shows where its severity came from.

| Source | How the severity is set | Calibration |
|---|---|---|
| Scanner | The tool's own rule severity | Not calibrated to your context. Measured against owner-reviewed references: 35/52 exact, 45/52 within one level (below the thresholds; kept on record) |
| AI (`severity_source: rubric`) | The challenge model answers the eleven CVSS v4.0 base metrics under SAFE's registered rubric; SAFE validates them, builds the vector and scores it with the official FIRST tables, then maps the score to a level | Independent evaluation (M8 Stage E): **22/31 exact (71.0 %), 31/31 within one level**, accepted with qualifications (below) |
| AI (`severity_source: proposed`) | The reviewer's proposed level, used only when no valid rubric assessment exists | Not separately validated |
| Publisher | A CVSS score from a publisher's vector, for example a dependency advisory | As published |

**The rubric's default assumptions** apply when the material is silent:

- the application is deployed as its material describes;
- it is reachable over the network by its intended users;
- only visible protections exist;
- the least-privileged attacker is assumed;
- tokens, keys and hashes are security-critical.

The rubric sees the finding's description and cited excerpts, not whole files.

**The rubric vector is not a CVSS score of the finding.** Reports show it as the basis of the AI severity. The
finding's `cvss` field is filled only from a publisher's vector.

### How accurate is severity?

Treat every severity as **approximate, ±1 level**.

- **Margin.** The independent criterion (≥ 70 % exact, ≥ 95 % within one level, on at least 20 items) was met with
  a one-item margin.
- **Low end.** The evaluation set had one low reference and no informational one, so the low end is effectively
  unmeasured.
- **Over-rating.** The rubric tends to rate **one level high** when the deployment is not described: injection,
  path traversal and prototype pollution in particular. On SAFE's owner-reviewed corpus it rated a debug-mode
  finding critical where the reference was medium.
- **Rubric versus unguided proposal.** On the same findings, the reviewer's unguided proposal scored as well as the
  rubric. The rubric's advantage is traceability (a validated vector and rationale), the separation of severity from
  confidence, and erring high rather than low. It is not demonstrably higher accuracy.
- **Your context decides.** Describe the deployment in the repository (for example in its README), and re-rate
  findings with your own knowledge of exposure, data and controls.

## Dispositions

```bash
safe findings disposition asm_… FINDING_REF false_positive --reason "…"
safe findings disposition asm_… FINDING_REF fix_claimed --reason "…"
safe findings disposition asm_… FINDING_REF reopened --reason "…"
```

A disposition never deletes a finding; history is kept in the audit chain. `fix_claimed` opens a remediation record.
Only re-test evidence can verify a fix ([Remediation](remediation.md)).
