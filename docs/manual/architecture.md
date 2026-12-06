# Architecture

SAFE is one Python engine with two front ends, the `safe` CLI and the SAFE Console. Everything runs locally under
your user account.

```text
  safe CLI ─────┐                     ┌──> Assessment runner (one per assessment, own process group)
                ├──> Engine ──────────┤       └──> Workers: sandboxed scanners, AI units, dynamic executor
  SAFE Console ─┘   (state machine,   │
  (browser, via     policy, approvals,└──> SQLite state (WAL)  +  evidence files (fsynced first)
  local service on  governance)
  127.0.0.1)
```

| Part | Responsibility |
|---|---|
| **Engine** | Assessment state machine, planning, authorization, policy enforcement, approvals, evidence and governance. Every state change goes through one transition function |
| **Local service** | FastAPI on `127.0.0.1` only: the console's static export and a local API. Host, Origin and CSRF checks, no permissive CORS, a request size limit, per-principal rate limits, one-time launch tokens |
| **Runner and workers** | Each assessment runs in its own process group with heartbeats, fenced by a run epoch. Workers are supervised; signals go only to identity-validated owned processes |
| **Scanner adapters** | Pinned tools in a Seatbelt sandbox without network, normalized findings with stable fingerprints, CWE/CVE validation |
| **Standards** | Immutable, hash-pinned catalogs; coverage with explicit denominators; the CVSS v4.0 calculator |
| **AI engine** | Provider-independent sessions: context minimization, disclosure manifests approved by hash, strict response schemas, billing preflight, requested and effective model checks. The model never holds a tool |
| **Dynamic engine** | Replica builder, isolation verification, typed operations, the policy enforcement point, approvals bound to exact actions, verified cleanup |
| **Reporting and governance** | One canonical report document rendered to every format; evidence classes; the release gate; risk acceptance; remediation; a hash-chained audit |

## Trust boundaries

- **Target content, scanner output and model output are untrusted data**, never instructions. The engine, not the
  model, enforces scope, tools and policy.
- **The browser is a client, not an authority.** The backend re-checks every action; governance writes need your
  authenticated console session.
- **AI, adapter, dynamic and scanner code cannot import governance.** A test enforces this.

## Data

| Store | Content |
|---|---|
| `state.db` (SQLite, WAL) | Targets, assessments, phases, work units, findings, AI sessions and requests, approvals, governance |
| Evidence directory | Snapshots, raw outputs, exchanges, reports, each referenced by hash |
| `config.yaml` | The configuration, pinned per assessment by hash |

Architecture decisions are recorded as ADRs in
[`docs/adr/`](https://github.com/audiophreak/safe/tree/main/docs/adr), and the full design in
[`architecture.md`](https://github.com/audiophreak/safe/blob/main/docs/architecture.md).
