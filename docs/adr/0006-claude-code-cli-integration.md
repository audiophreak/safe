# ADR-0006: Integrate Claude Code through the unmodified CLI in safe mode

- **Status:** Accepted (M0), verification in M4
- **Date:** 2026-12-01

## Context

SAFE must support Claude Code first, prefer subscription-based execution where permitted, never extract OAuth tokens, and isolate target configuration. Verified on 2026-12-01: CLI 2.1.326 provides `-p`, stream-json I/O, `--json-schema`, `--model`, `--effort`, `--session-id/--resume`, `--tools`, `--safe-mode`, `--restricted`, `--strict-mcp-config`; `--bare` never reads OAuth/keychain (API key only); `--safe-mode` keeps auth while disabling hooks, CLAUDE.md, plugins and MCP. Anthropic's legal page forbids third-party products from offering or intermediating Claude.ai login, and allows end users to sign in to the unmodified binary themselves.

## Decision

Run the user's installed `claude` binary as a supervised subprocess with `--safe-mode`, restricted tools, JSON Schema output and SAFE-generated session IDs; never use `--fallback-model`; read plan facts only via `claude auth status`. Provide an opt-in API-key adapter (key in Keychain) for automation/products. Do not adopt the Agent SDK library in v1 (it wraps the same CLI and adds a dependency); re-evaluate in M4.

## Consequences

- Subscription use stays inside Anthropic's documented end-user path; SAFE handles no credentials.
- `--bare` is unusable with subscription auth; isolation relies on `--safe-mode` + `--strict-mcp-config` + tool restriction + AI-view cwd + env allowlist, verified by contract tests (AC-M4-04).
- Fable models may bill usage credits in `-p` mode without prompting (Pro: always; Max: beyond 50 % weekly) → spend-class gating (AI-06).
- Claude Code writes session transcripts to the user's Claude config dir; SAFE tracks and can purge its sessions.
