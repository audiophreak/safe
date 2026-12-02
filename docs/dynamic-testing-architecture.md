# AI-directed dynamic testing architecture

Status: M0 design, amended 2026-12-01 (targets, aggressiveness policies P1–P5, exploit-validation
approvals: [targets-and-testing-policies.md](targets-and-testing-policies.md), ADR-0017–0019).
Delivered in M5.

**Policy enforcement point inputs (amendment):** every action proposal carries its capability and
policy level; the PEP checks selection, effective ceiling (selected policy ∩ environment ceiling ∩
manifest ∩ v1 production limit), target identity re-verification, manifest scope, budgets and
rate limits, and — for P4 — a matching, unexpired approval whose bound tuple equals the action
about to execute. P5 actions must match a pre-authorized rule. Proposals requesting broader
permissions are denied and recorded as security events.

## 1. Loop

```mermaid
flowchart TB
    A["1 Discover runtime & interfaces<br/>(routes, OpenAPI, processes, sockets, XPC, files)"] --> B["2 Analyze: architecture, controls,<br/>static findings, threat model"]
    B --> C["3 Hypotheses<br/>(model proposes, ranked, each with<br/>expected evidence & stop conditions)"]
    C --> D["4 Select bounded procedure<br/>from adapter catalogue"]
    D --> PEP{"Policy enforcement point<br/>manifest · egress · rate · budget"}
    PEP -- deny --> C
    PEP -- needs approval --> W["WAITING_FOR_APPROVAL"]
    PEP -- allow --> E["5 Execute via restricted adapter"]
    E --> F["6 Capture evidence<br/>(request/response, logs, process state, screenshots)"]
    F --> G["7 Evaluate: supported / refuted / inconclusive<br/>(engine rules + model interpretation)"]
    G --> H["8 Adapt next hypotheses"]
    H --> C
    G --> I["9 Correlate with source (file:line)"]
    I --> J["10 Regression test recommendation<br/>(+ generated test, not auto-committed)"]
    J --> K["11 Finding with verification status"]
```

The model never holds a tool that touches the target. Each turn it returns a JSON **action
proposal** (`schemas/dynamic-action.schema.json`): adapter ID, operation, parameters, the
hypothesis it serves, expected observation and a safety rationale. The engine validates and
executes it, then returns the observation (redacted, size-capped, marked untrusted).

## 2. Adapters

| Adapter | Operations (examples) | Mechanism | Determinism | v1 |
|---|---|---|---|---|
| `http` | request with method/path/headers/body against manifest origins | httpx, no redirects off-origin, cookie jar per identity | High | MUST |
| `openapi` | enumerate operations, schema-conformant/violating calls | Schemathesis as library/CLI | High | MUST |
| `browser` | navigate, fill, click by role/label, read DOM/a11y tree, capture console/network | Playwright (Chromium), isolated profile, egress-proxied | Medium | MUST |
| `browser-devtools` | CSP/cookie/storage inspection, network log | Playwright CDP session | High | SHOULD |
| `zap` | passive scan of proxied traffic; scoped active scan rules | ZAP daemon on loopback, API key, context = manifest scope | Medium | SHOULD |
| `api-contract` | compare responses to declared schemas (Zod/OpenAPI) | Schemathesis checks | High | MUST |
| `process` | start test build with args/env from manifest; observe exit, stdout/err | supervised subprocess in isolated workspace | High | MUST |
| `fs-observe` | create/inspect files in isolated workspace; symlink/race probes in sandbox dir | Python, O_NOFOLLOW, workspace containment | High | MUST |
| `proc-observe` | list target process tree, open files, sockets (own processes only) | `libproc` via ctypes / `lsof -p` for owned PIDs | High | MUST (macOS), SHOULD (Linux) |
| `ipc-observe` | Unix socket permissions, XPC/Mach service names from plists, launchd job config (read) | stat, `launchctl print` (read), plist parsing | High | MUST (macOS) |
| `macos-app` | launch test build, query accessibility tree, invoke menu items, read windows | AX API through a small signed helper or Playwright-equivalent; requires Accessibility permission | Medium | SHOULD |
| `macos-gui-visual` | screenshot + coordinate actions | Computer-use style; requires Screen Recording + Accessibility; unlocked session | Low | MAY (disabled by default) |
| `regression` | run a generated or existing test against the test build | target's own test runner in isolated workspace | High | MUST |

Preference order: structured API → contract/schema → accessibility tree → visual GUI.

## 3. Isolation and safety controls

| Control | Design |
|---|---|
| Authorization manifest | YAML, owner-signed by explicit console/CLI approval (hash recorded): target build source (snapshot commit), runtime endpoints (origins, ports, socket paths, bundle IDs), allowed adapters/operations, identities (synthetic test accounts), data rules, rate limits, time window, egress allowlist, prohibited actions, cleanup steps |
| Isolated environment | Per-assessment workspace `~/SecurityAssessments/<id>/runtime/`; test builds from the snapshot; databases/containers created by SAFE with unique names and labels `safe.assessment=<id>`; never the owner's dev DB |
| Synthetic data | Fixture generators per profile; manifest declares "no production data"; manifests pointing at non-loopback/non-private hosts are refused unless the target is declared staging (owner attestation) or production (separate production authorization, P1/P2 only in v1) |
| Egress restriction | Dynamic adapters use a SAFE egress proxy (loopback) that enforces the allowlist; browser and ZAP configured to use it; container networks `internal: true` unless allowlisted |
| Rate limits | Token bucket per target (default 5 req/s, burst 10) and per adapter; ZAP active scan threads capped |
| Resource limits | Per-process CPU time/RSS limits (`resource.setrlimit` where effective; supervision watchdog otherwise), container `--cpus/--memory`, disk quota checks |
| Timeouts | Per operation (default 30 s), per hypothesis, per phase, global wall-clock |
| Target validation | Before testing: resolve endpoints → must be loopback/link-local/manifest-listed private test net; fingerprint check (expected health route/version string/bundle ID + code signature of the test build) |
| Cleanup | Recorded resource inventory (containers, temp DBs, processes, files); cleanup on any terminal state; leftovers listed in the report |
| Credentials | Only synthetic test identities created for the test build; never the owner's real accounts or provider keys; env for test builds built from manifest allowlist |

## 4. Evidence rules for dynamic findings

- `CONFIRMED_RUNTIME` requires: the executed request/action record, the raw response/observation
  (hashed), the expected-vs-actual assertion evaluated by the engine, and reproduction steps that
  SAFE re-ran at least once with the same outcome (or a documented reason it is non-repeatable).
- Model interpretation is attached as narrative, never as the proof.

## 5. macOS permissions and prerequisites

| Capability | Permission | Detection | When missing |
|---|---|---|---|
| Accessibility-tree automation | Accessibility (TCC) for the helper or terminal | `AXIsProcessTrusted()` | `WAITING_FOR_APPROVAL` with instructions; never prompts silently mid-run |
| Screenshots | Screen Recording | `CGPreflightScreenCaptureAccess()` | Same |
| Apple Events automation | Automation (per target app) | Attempt with error check | Same |
| GUI session | Unlocked console session, display awake | `CGSessionCopyCurrentDictionary` (locked flag), display state | Phase paused: "GUI session locked"; not a failure |

SAFE never modifies TCC databases or security settings; the owner grants permissions in System Settings.

## 6. Computer use

Claude Code's computer-use capabilities (desktop app) are not assumed available to an unattended
`claude -p` run. v1 implements native GUI testing through SAFE-owned accessibility adapters;
visual computer use is a P2 option to be evaluated against Anthropic's supported interfaces.
