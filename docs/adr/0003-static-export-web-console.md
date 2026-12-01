# ADR-0003: Web console as a Next.js static export served by the API

- **Status:** Accepted (M0)
- **Date:** 2026-12-01

## Context

The brief prefers Next.js/React/TypeScript/Tailwind/shadcn and asks to evaluate simpler alternatives and to avoid development servers in routine operation.

## Decision

Build the console with Next.js (App Router) using `output: "export"`; FastAPI serves the static files. No Node.js process at runtime. All data via `/api/v1` + SSE.

## Consequences

Alternatives evaluated:

| Option | Pros | Cons |
|---|---|---|
| Next.js static export (chosen) | Preferred stack; shadcn/ui; strong typing; no runtime Node; matches owner's web template skills | Build toolchain (Node) needed for development and release builds; no server components/route handlers |
| Next.js server (`next start`) | Full Next features | Second runtime process, second auth surface, duplicate API temptation (violates ARC-02) |
| Server-rendered Jinja + HTMX | Smallest dependency tree; Python only | Weaker interactive monitoring UX, less component reuse, diverges from preferred stack |
| Vite + React SPA | Lighter build than Next | Loses Next conventions used across the owner's projects; similar outcome to static export |

Static export keeps a single trusted server (FastAPI) and the preferred UI stack. Release artifacts ship prebuilt console assets inside the wheel so end users need no Node.
