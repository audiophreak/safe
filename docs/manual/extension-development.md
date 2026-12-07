# Extension development

SAFE 1.1.0 has **no plugin interface**: it loads no third-party extensions at run time. This is deliberate. Every
capability runs inside SAFE's sandboxing, authorization and evidence rules, so new capabilities are added as
reviewed contributions to the source.

## Where contributions fit

| Extension point | Where | Requirements |
|---|---|---|
| Scanner adapter | `src/safe_framework/scanners/adapters.py`, `tools.yaml` | A pinned tool with an official source and a verifiable SHA-256; it runs in the Seatbelt sandbox without network; output normalized to SAFE findings; a failure is never a clean result; tests on synthetic fixtures |
| Semgrep rules | `src/safe_framework/scanners/rules/`, `rules_iac/` | SAFE-authored rules under Apache-2.0, each with positive and negative synthetic tests |
| Standards catalog | `src/safe_framework/standards/descriptors/` | An official, machine-readable source with a pinned SHA-256, licence and attribution; a parser; never invented requirement text |
| Applicability profile or SAFE-authored baseline | `src/safe_framework/standards/authored/` | Versioned; archived versions kept; labelled as SAFE-authored |
| AI prompt or schema | `src/safe_framework/ai/prompts.py`, `schemas.py` | A new prompt version (the old one stays reproducible); pinned prompt hashes; strict response schemas; model output stays untrusted |
| Dynamic operation | `src/safe_framework/dynamic/` | A typed, bounded operation with its policy level, enforced by the policy enforcement point; evidence capture; tests against synthetic replicas |
| Runtime base image | `src/safe_framework/runtime/images.py` | Official publisher, digest-pinned, licence recorded, never pulled implicitly |
| Report renderer | `src/safe_framework/reporting/` | Renders the one canonical document; escapes everything for its format; adds no format-specific facts |

## Rules every change follows

- No shell strings: subprocesses get argument lists.
- Every path from a user, the browser, a target or a model is resolved and checked for containment.
- Every state change goes through the store's transition function. Every signal goes through SAFE's identity
  validation.
- Target content and model output are data, never instructions. The engine enforces scope and authorization.
- AI, adapter, dynamic and scanner code never imports governance.
- Tests use only temporary directories, synthetic targets and synthetic processes, and no live AI.

## Developing

```bash
git clone https://github.com/audiophreak/safe.git && cd safe
uv sync --locked
uv run ruff check . && uv run mypy && uv run pytest -q
python3 tools/public_release_check.py
```

See [`CONTRIBUTING.md`](https://github.com/audiophreak/safe/blob/main/CONTRIBUTING.md) and
[`docs/development.md`](https://github.com/audiophreak/safe/blob/main/docs/development.md). The project's milestone
and decision history is in [`PROJECT-STATUS.md`](https://github.com/audiophreak/safe/blob/main/PROJECT-STATUS.md).
