# ADR-0026: SAFE Console served as a static export with per-page script-hash CSP

- **Status:** Accepted for M6
- **Date:** 2026-12-02
- **Amends:** ADR-0003 (static-export web console), ADR-0014 (shared controller and local sessions)

## Context

ADR-0003 chose a Next.js static export served by SAFE's own FastAPI service, with no Node.js server
at runtime. The gateway's CSP (`script-src 'self'`) forbids inline scripts. Next's App Router export,
however, emits small inline bootstrap scripts (the React Server Component payload) in every page.
Allowing `'unsafe-inline'` would undo the XSS defence that matters most for a console that displays
hostile target content.

## Decision

1. The console source lives in `console/`. It uses the Developer Platform stack (Next.js 16, React 19,
   TypeScript, Tailwind 4, shadcn-style components) with exact pins, `ignore-scripts=true` and a
   registry snapshot date. `tools/build_console.py` builds, verifies and copies the export into
   `safe_framework/service/console/`, which ships in the wheel with a SHA-256 manifest. The build id is
   fixed, so builds are deterministic.
2. A last-registered catch-all route serves export files:
   - allowlisted path characters and file types;
   - no `.`/`..` segments;
   - the resolved path must equal the literal path inside the export root, so there are no symlinks
     and no escape;
   - page routes map to `<page>.html`;
   - GET and HEAD only.
   `api/`, `auth/` and `static/` never fall through to it.
3. For HTML, the app computes the SHA-256 of every inline `<script>` body (cached by file identity) and
   passes the list in an internal header. The gateway removes the header and composes
   `script-src 'self' 'sha256-…' …`, accepting only well-formed hash tokens, at most 64. All other CSP
   directives are unchanged; the export contains no inline styles (`style-src 'self'`).
4. Console files carry no data and are public. Every datum comes from authenticated APIs. The CSRF
   token stays in memory; nothing is written to browser storage; dark-mode choice is not persisted.
5. The console holds no assessment logic. Read models (`console_api.py`) delegate to the engine.
   Mutations reuse the existing gateway protections (session + Origin + CSRF + rate limit) and the
   engine's own checks. Long-running dynamic runs are started as a detached executor process, so a
   browser refresh or close never affects them.
6. Startup and shutdown are `safe console` and `safe console stop`. There is no auto-start.

## Consequences

- Strict CSP without `'unsafe-inline'` is enforced and tested per page (set equality of hashes) and
  in every browser test (zero violations).
- Rebuilding the console changes the hashes automatically; no manual CSP maintenance.
- Node.js is needed only to build the console, never to run SAFE.
- The export (≈ 1 MB) is committed so that the wheel builds without Node.
