# ADR-0045: Provider wire schemas for structured output, and bounded pilot recovery

- **Status:** Accepted for M8 (2026-12-05, under the owner's Stage C assignment)
- **Relates to:** ADR-0016, ADR-0038, ADR-0042, ADR-0044; docs/m8-stage-c-plan.md

## Context

The first live Stage C pilot, run on 2026-12-05 at commit 8d25e5a, sent two requests. The Messages API rejected both
with HTTP 400 `invalid_request_error`, before inference. The complete provider messages, read from SAFE's private
ledger, were:

- architecture: `output_config.format.schema: For 'array' type, property 'maxItems' is not supported`;
- review: `output_config.format.schema: For 'integer' type, properties maximum, minimum are not supported`.

The API reports only the first unsupported keyword it meets.

**Root cause.** SAFE sent its canonical Pydantic response schema unchanged as `output_config.format.schema`. That
schema bounds every list, string and integer. The API's constrained decoding supports only a subset of JSON Schema
(platform.claude.com, "Structured outputs", reviewed 2026-12-05):
- unsupported: `minimum`/`maximum`/`multipleOf`, `minLength`/`maxLength`, `maxItems`, and `minItems` other than 0 or 1;
- also unsupported: recursive schemas and `oneOf`;
- `additionalProperties` must be false;
- `pattern` is supported only in simple forms;
- at most 24 optional properties and 16 union-typed properties per request.

The offline tests did not catch the defect, because the SDK-shaped fake client accepted any schema.

The pilot gate worked: nothing else was sent. The pilot session ended `COMPLETED_WITH_LIMITATIONS`, a terminal state
with no supported transition back.

## Decision

1. **Two schemas per phase.**
   - The **canonical** schema keeps every constraint. Every response is validated against it before anything is
     recorded (`schemas.parse_response`), and a violating response is `invalid_output`.
   - The **wire** schema exists only at the provider adapter boundary
     (`Provider.wire_schema`, `safe_framework/ai/wire.py`). It is never used for validation.
2. **Official transformation, then an audit.**
   - The API adapter derives the wire schema with the pinned SDK's public `anthropic.transform_schema` (SDK 2.9.0).
     It moves unsupported keywords into the field description (for example `{maxItems: 50}`), forces
     `additionalProperties: false`, and keeps `enum`, `const`, `required`, `$ref`/`$defs` and `minItems` 0/1.
   - SAFE then audits the result against an allowlist and the documented limits. Anything outside them raises
     `SchemaIncompatible` **before** a request is recorded or sent.
   - There is no fallback to unconstrained output and no model substitution. Every phase is covered: architecture,
     threat model, review and challenge, for both Fable 5.2 and Opus 5.5 (the wire schema depends on the phase only).
3. **Evidence.**
   - Each request's evidence records the canonical schema and the exact wire schema with its sha256.
   - Provider errors are recorded completely and sanitized: class, HTTP status, error type, the provider's message
     and request id. They are redacted and bounded to 1,000 characters, and never contain prompts or keys.
4. **Bounded pilot recovery** (`tools/m8_stage_c.py --recover-pilot`).
   - A replacement pilot session is created for the same manifest entry only when **all** of these hold:
     - every request of the recorded pilot was rejected during schema validation (HTTP 400, `output_config.format.schema`,
       no usage, no response);
     - no later manifest session sent anything;
     - no replacement exists yet (at most one);
     - every phase's wire schema passes the audit offline;
     - the cumulative consumption since the authorization still leaves the manifest's worst case inside the ceiling.
       This includes the rejected requests' conservative charges.
   - The replacement uses the same completed static assessment. Its disclosure manifest must equal the approved
     pilot's, or it is cancelled.
   - The failed session, its requests and their charges stay in the record. The scorer reports the failed session as
     PENDING (no model output), never as misses.
5. **Authorization integrity.**
   - The authorization binds the Stage C manifest sha256, which covers the sessions, routes, prompts, frozen inputs
     and limits. Response schemas are not a bound input, so the wire fix leaves sha256 `139d9b2f…0588d` unchanged
     (pinned by a test).
   - The replacement executes the manifest's own pilot entry; it adds no session to the plan.
   - At most 40 requests may reach inference. Requests rejected before inference are counted separately and stay in
     the record.
   - Retries stay at 0.

6. **Schema probe without inference.**
   - Until the pilot is accepted, each run first offers every (phase, model) wire schema to the provider's token
     counting (`messages.count_tokens`). Token counting runs no inference and consumes no credits.
   - The probe carries only a fixed synthetic sentence and the schema: no prompt, and no target or assessment
     content.
   - A rejection naming `output_config.format` stops the run before the pilot. Any other outcome is recorded as
     inconclusive. Token counting is not documented to compile the grammar, so acceptance supports the fix but does
     not prove it; the pilot remains the validation.

## Consequences

- Constraints the API cannot enforce are guidance to the model and are enforced by SAFE. An answer that breaks one is
  discarded as `invalid_output`, and that request's consumption is still counted.
- An SDK upgrade that changes `transform_schema` is caught by the audit, which refuses before sending, and by the
  per-phase tests.
- The two rejected pilot requests stay charged at their reserved upper bound, USD 2.61 in total. The provider reported
  no usage for them; the Console is authoritative.
