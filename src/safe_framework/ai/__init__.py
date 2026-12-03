"""Provider-independent AI assessment engine (M4).

The engine prepares bounded, redacted, owner-approved context from a verified snapshot, sends it
through one of four providers (deterministic fake, manual user-operated Claude Code workflow,
optional unmodified local Claude Code, optional user-configured API) and turns validated,
schema-conformant responses into *suspected* findings. Every decision that matters — what may be
disclosed, whether a request may be made, what a response may change, which status a finding gets —
is made by engine code, never by a model. See ``docs/ai-assessment-architecture.md`` and ADR-0022.
"""
