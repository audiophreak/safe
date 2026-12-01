# Architecture decision records

| ADR | Title | Status |
|---|---|---|
| [ADR-0001](0001-product-name-safe.md) | Product name SAFE | Proposed (owner decision D1) |
| [ADR-0002](0002-python-engine-stack.md) | Python engine with uv, Typer, FastAPI, Pydantic | Accepted (M0) |
| [ADR-0003](0003-static-export-web-console.md) | Web console as a Next.js static export served by the API | Accepted (M0) |
| [ADR-0004](0004-sse-progress-streaming.md) | Server-Sent Events for progress | Accepted (M0) |
| [ADR-0005](0005-sqlite-state-store.md) | SQLite (WAL) as the single state store | Accepted (M0) |
| [ADR-0006](0006-claude-code-cli-integration.md) | Integrate Claude Code through the unmodified CLI in safe mode | Accepted (M0), verification in M4 |
| [ADR-0007](0007-no-pause-in-v1.md) | No pause control in v1; stop and resume from checkpoint | Accepted (M0) |
| [ADR-0008](0008-pydantic-json-schema.md) | Pydantic models as the schema source of truth | Accepted (M0) |
| [ADR-0009](0009-default-release-gate-policy.md) | Default release gate policy | Accepted (M0) |
| [ADR-0010](0010-licence-apache-2.md) | Apache License 2.0 | Proposed (owner decision D2) |
| [ADR-0011](0011-runner-process-per-assessment.md) | One supervised runner process per assessment | Accepted (M0) |
| [ADR-0012](0012-engine-mediated-dynamic-actions.md) | Engine-mediated action loop for AI-directed dynamic testing | Accepted (M0) |

Template: copy any ADR; sections Context, Decision, Consequences; status Proposed → Accepted → Superseded.

