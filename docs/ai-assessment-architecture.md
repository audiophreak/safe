# AI assessment architecture

> **M4 update (2026-12-02).** The provider-independent AI engine is implemented:
> [m4-implementation.md](m4-implementation.md), [ADR-0022](adr/0022-ai-provider-integration-and-trust-boundary.md),
> [ADR-0023](adr/0023-ai-billing-budgets-and-ledger.md), [ai-billing-policy.md](ai-billing-policy.md),
> [ai-data-disclosure-policy.md](ai-data-disclosure-policy.md).
>
> Where the implementation differs from the M0 design below, the M4 documents win. The main
> differences:
>
> 1. **AI work runs in AI sessions.** A session attaches to a completed static assessment and is
>    not a phase inside the runner.
> 2. **Claude Code runs with no tools at all** (`--tools ""`). Context travels on stdin, not
>    through a read-only AI view. `--output-format json` is used rather than stream-json, and SAFE
>    session ids/resume are not used (`--no-session-persistence`).
> 3. **The API key comes from a named environment variable**, not Keychain (DATA-05 is revisited
>    at the gate).
> 4. **A manual, owner-operated workflow** was added.
> 5. **Disclosure approval is bound to a manifest hash.**
> 6. **Only the offline fake and manual providers are operational.** The Claude Code and API
>    adapters are implemented but disabled, and were tested only against a local stub and an
>    SDK-shaped fake client.
>
> SAFE makes no claim that Anthropic has approved its integration.

Status: M0 design. Facts marked **[verified]** were checked on 2026-12-01 against the installed
Claude Code CLI or Anthropic's official documentation; everything else is design.

> **M1 update (owner decisions D3/D5, ADR-0016).** Account and billing configuration is deferred
> to M4; SAFE makes no billable model calls in M1 and ships only a deterministic offline fake
> provider. The Claude subscription integration below is a *candidate* design: SAFE does not claim
> that Anthropic has approved it, and the supported integration and authentication design is
> decided at the M4 gate. Fail-closed billing requirements: BILL-01…08 in
> [requirements.md](requirements.md). The single M0 model probe recorded in §3.1 was made before
> metered usage was authorized and is recorded as a process deviation in `PROJECT-STATUS.md`.

## 1. Role of AI in SAFE

AI is used for reasoning tasks deterministic tools cannot do well: architecture understanding,
threat modeling, white-box review of business logic and cross-component flows, dynamic-test
hypothesis generation and adaptation, evidence interpretation, adversarial challenge passes and
remediation verification. AI output is always **a proposal or an interpretation**; verification
status is assigned by engine rules from captured evidence ([evidence-and-data-model.md](evidence-and-data-model.md)).

## 2. Model adapter contract (M4)

```python
class ModelAdapter(Protocol):
    id: str                                        # "claude-code", "anthropic-api", "fake"
    def discover(self) -> ProviderStatus: ...      # installed? version? authenticated? plan facts (no secrets)
    def validate_model(self, req: ModelRequest) -> ModelValidation: ...
        # requested model id, effort; known/unknown; spend class (included / may bill credits / API billed)
    def open_session(self, spec: SessionSpec) -> SessionHandle: ...
        # session id (SAFE-generated UUID), phase id, system prompt ref (versioned), output JSON Schema,
        # tool policy (none | read-only snapshot view | SAFE action schema), budgets, cwd = AI view dir
    def run_turn(self, h: SessionHandle, msg: TurnInput) -> Iterator[ModelEvent]: ...
        # streamed, structured events; cancellable; heartbeats
    def resume(self, h: SessionHandle) -> SessionHandle: ...
    def cancel(self, h: SessionHandle) -> CancelResult: ...   # local termination guaranteed; provider-side not
    def effective_model(self, h: SessionHandle) -> ModelEvidence: ...  # what the provider reported, verbatim
```

A `fake` adapter with scripted responses is part of the test suite; contract tests run against it
and (at M4, with owner approval) against the real adapter.

## 3. Claude Code integration

### 3.1 Verified facts (installed environment)

| Fact | Status |
|---|---|
| Claude Code CLI **2.1.326** at `/opt/homebrew/bin/claude` | [verified] |
| CLI flags available: `-p/--print`, `--output-format json|stream-json`, `--input-format stream-json`, `--json-schema`, `--model`, `--effort low|medium|high|xhigh|max`, `--session-id`, `--resume`, `--fork-session`, `--no-session-persistence`, `--tools`, `--allowedTools`, `--disallowedTools`, `--permission-mode` (incl. `dontAsk`, `plan`), `--permission-prompts none`, `--mcp-config`, `--strict-mcp-config`, `--setting-sources`, `--settings`, `--safe-mode`, `--restricted`, `--bare`, `--add-dir`, `--fallback-model`, `--max-budget-usd` (API key users only) | [verified: `claude --help`] |
| `--bare` reads **only** `ANTHROPIC_API_KEY`/`apiKeyHelper`; OAuth and keychain are never read → incompatible with subscription login | [verified: `--help` text] |
| `--safe-mode` disables CLAUDE.md, skills, plugins, hooks, MCP servers, custom agents/commands; auth, model selection and built-in tools work normally | [verified: `--help` text and a successful probe] |
| `--restricted` removes code-running tools and WebFetch unless named, ignores user/project/local settings files, confines file tools to the working directories, refuses `bypassPermissions` | [verified: `--help` text]; auth behaviour under `--restricted` to be verified at M4 |
| Standalone CLI login (clean environment) reports `authMethod: claude.ai` and a subscription type; `claude auth status` exposes plan facts as JSON without secrets | [verified: `claude auth status`]; the reported plan differs from the brief → owner decision D3 (details in private notes) |
| `claude -p --model claude-fable-5-2 --effort low --safe-mode --tools ""` returned `success` with `modelUsage` keyed `claude-fable-5-2` and a notional `total_cost_usd` | [verified, one probe] |
| Fable 5.2 is available on all paid plans (Pro, Max, Ultra, Team, Enterprise) | [verified: support.claude.com "Claude Fable models on your plan"] |
| On **Pro**, Fable is not included in plan limits and runs on pay-as-you-go **usage credits from the start**; on **Max/Ultra**, up to 50 % of weekly limits may be used on Fable, then credits or another model | [verified: same article] |
| In `-p` mode and in Agent SDK apps, Claude Code never asks for consent and bills Fable to usage credits without asking when a request would bill to credits | [verified: code.claude.com/docs/en/model-config] |
| `claude -p` and the Agent SDK signed in with a Claude plan draw from subscription limits (update of 7 Oct 2026); monthly API credits on Max/Ultra/Team apply only to API-key use via a linked Console org | [verified: support.claude.com article 15036540, dated 30 Oct 2026] |
| Effort levels for Fable models: low, medium, high, xhigh, max; Fable 5.2 default medium | Documented (from model-config page; extracted summary, re-verify verbatim at M4) |
| Anthropic does not permit third-party developers to offer Claude.ai login in their applications, or to route requests through Free/Pro/Max/Ultra credentials on behalf of their users, or to collect/store/intermediate Claude.ai credentials; the Claude Code binary must not be modified; end users may sign in to the unmodified binary with their own subscription | [verified: code.claude.com/docs/en/legal-and-compliance] |

### 3.2 Integration decision (ADR-0006)

**Use the unmodified `claude` CLI as a subprocess** (`-p`, `--output-format stream-json`,
`--input-format stream-json`), not the Agent SDK library, for v1:

- It is the simplest supported mechanism that gives explicit model selection, effort, structured
  streaming, session IDs/resume, tool restriction, JSON-Schema-validated output and cancellation
  (process-group termination).
- The Python Agent SDK wraps the same CLI; adopting it adds a dependency without new capability
  for SAFE's needs. Re-evaluate at M4 if stream-json handling proves brittle.
- SAFE never reads, copies, stores or forwards Claude credentials. The owner signs in to the
  official binary themselves; SAFE only runs it, and reads `claude auth status` (JSON, no
  secrets) to show plan facts.
- **Policy caveat for public distribution:** SAFE is a tool each user runs locally with their own
  login, which matches the "end user signs in to the unmodified binary" carve-out, but Anthropic's
  terms restrict third-party products. The manual will tell users to review Anthropic's terms and
  will offer the API-key provider as the supported route for products/automation. This is a
  documented risk, not legal advice (owner decision D5).

### 3.3 Invocation profile (designed; verified in M4 contract tests)

```text
claude -p
  --input-format stream-json --output-format stream-json --verbose
  --model <requested model id>                 # never an alias in recorded config; alias resolved & recorded
  --effort <phase effort>
  --session-id <SAFE uuid> | --resume <SAFE uuid>
  --safe-mode                                   # no hooks, CLAUDE.md, plugins, MCP from user or target
  --strict-mcp-config [--mcp-config <SAFE action bridge>]   # only when the MCP bridge is enabled
  --tools "Read,Grep,Glob"   | --tools ""       # read-only AI view, or no tools at all
  --permission-mode dontAsk --permission-prompts none
  --json-schema <phase output schema>
  (never: --fallback-model, --dangerously-skip-permissions, --bare with OAuth expectations)
cwd = ~/SecurityAssessments/<id>/ai-view/<phase>/   (redacted, in-scope, read-only copy)
env = allowlist {HOME, USER, LOGNAME, PATH(minimal), LANG, TMPDIR(assessment-owned)}; no ANTHROPIC_* unless the API provider is selected
```

Side effects to account for: Claude Code stores session transcripts under the user's Claude
config directory (`~/.claude/projects/...`). SAFE records the session IDs it created so they can
be found and purged (`claude purge` exists for project data) per the retention policy; an
isolated config directory is evaluated at M4 only if it keeps the supported login working.

### 3.4 Model selection, verification and no silent substitution

- Each phase has its own `{provider, model, effort}`; Deep defaults: threat modeling, white-box
  review, dynamic testing and challenge pass on the selected high-reasoning model (owner's
  preference: `claude-fable-5-2`); scanner-result triage may use a cheaper model if the owner
  configures it.
- **Requested model** = configured ID. **Effective model** = the model the provider reports
  (`system/init` event `model` field and `result.modelUsage` keys). If the requested model is not
  among them, or an additional unexpected model produced assistant output, the phase is marked
  `model_unverified` and paused for owner decision. Internal auxiliary model use reported by the
  provider is recorded and disclosed as a limitation, not hidden.
- `--fallback-model` is never passed. If the model is unavailable (error, entitlement, rate limit
  beyond retry budget), the phase enters `WAITING_FOR_APPROVAL` with the reason; the owner picks
  an alternative explicitly.
- Effort actually applied cannot be independently observed from output; SAFE records it as
  "requested effort: X (not independently verifiable)".

### 3.5 Spend safety

| Spend class | Example | Default policy |
|---|---|---|
| Included | Non-Fable model on a subscription | Allowed within SAFE turn/token budgets |
| May bill usage credits | Fable on Pro (always), Fable on Max beyond 50 % weekly | **Blocked** until `ai.spend.usage_credits_authorized: true` with a per-assessment notional cap |
| API billed | API-key provider | **Blocked** until `ai.spend.api_authorized: true` with a hard cap (`--max-budget-usd` + SAFE ledger) |

SAFE tracks the CLI's notional `total_cost_usd` per turn in a budget ledger and stops issuing turns
when the cap is reached (LC-08). SAFE cannot see whether a particular request was billed to
credits; the console says so and links to the provider's usage page.

## 4. Context isolation and prompt-injection defence

```mermaid
flowchart LR
    S[("Snapshot<br/>read-only")] --> F["Scope filter<br/>(profile + manifest paths)"]
    F --> X["Exclude agent/config files:<br/>.claude/, CLAUDE*.md, AGENTS.md, .mcp.json,<br/>.cursor*, hooks, .env*"]
    X --> R["Secret redaction<br/>(gitleaks rules + entropy) → tokens replaced by &lt;REDACTED:hash&gt;"]
    R --> V[("AI view (per phase)<br/>read-only copy")]
    V --> P["Prompt assembly:<br/>trusted SAFE instructions (versioned)<br/>+ untrusted data in delimited blocks"]
    P --> M["claude -p (safe-mode, limited tools)"]
    M --> O["Output → JSON Schema validation →<br/>policy check of any proposed action"]
```

- Layer 1 — **Data minimization:** only in-scope files; size caps; binary files excluded.
- Layer 2 — **Configuration isolation:** `--safe-mode`, `--strict-mcp-config`, cwd in the AI
  view (which contains no agent configuration files), env allowlist.
- Layer 3 — **Capability restriction:** no Bash, no Write/Edit, no WebFetch/WebSearch; at most
  Read/Grep/Glob over the AI view. Dynamic actions are not tools of the model; they are
  *proposals* in structured output, executed by SAFE after policy checks (see dynamic doc).
- Layer 4 — **Prompt structure:** SAFE instructions state that content in data blocks is
  untrusted; injection attempts in data are themselves reported as observations.
- Layer 5 — **Output validation:** JSON Schema, field-level limits, reference checks (every cited
  file/line must exist in the snapshot; every cited evidence ID must exist).
- Layer 6 — **Independent challenge pass:** a separate session (optionally a different model)
  reviews findings against evidence without seeing the first session's reasoning.

## 5. Sessions, ledgers and context management

- One model session per phase work unit group; session IDs persisted with the phase execution.
- **Assessment ledger** (SQLite + JSON export): hypotheses, decisions, findings proposed,
  evidence IDs, open questions. New sessions receive a compact ledger summary instead of whole
  transcripts — the ledger, not the provider's context window, is the source of truth.
- Work units are sized by file-set token estimates; large repositories are split by component
  (from architecture discovery).
- Resume: `--resume <session-id>` when the provider session exists; otherwise a fresh session
  seeded from the ledger (recorded as "context reconstructed").

## 6. Prompts

- `prompts/<phase>/<name>.v<N>.md` + `prompts/<phase>/<name>.schema.json`; prompt hash recorded
  in the manifest. Changes to prompts require a changelog entry and re-run of the AI evaluation set.

## 7. Remediation verification

Given a fixed commit, SAFE re-runs the deterministic checks and regression tests tied to each
finding, then asks the model to review the diff for the root cause (not just the symptom); status
moves to `FIXED_VERIFIED` only when the reproducer/regression evidence passes.
