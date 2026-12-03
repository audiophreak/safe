# AI data-disclosure policy (M4)

Status: implemented and tested on synthetic fixtures. Design: [ADR-0022](adr/0022-ai-provider-integration-and-trust-boundary.md).

## 1. Per-target policy

Every target has an AI disclosure policy (`safe ai policy show|set TARGET`). The default is
**disabled**. Changing the policy is recorded as a security event.

| Field | Values | Effect |
|---|---|---|
| `mode` | `disabled` (default) | No AI processing at all, not even the fake provider |
| | `public_code` | Source excerpts may be sent (after exclusions and redaction) |
| | `authorized_private_code` | As above, for private code; requires `--authorized-by` and `--authorized-at` |
| | `redacted_evidence_only` | Only the source lines that a deterministic, non-secret scanner finding cites (at most 20 lines each), redacted |
| `retention` | `standard` / `zero_data_retention` | With `zero_data_retention`, only the offline fake provider is allowed. SAFE cannot verify ZDR for any provider. **Fable 5.2 requires 30-day retention** and is never allowed |
| `prohibited` | `credentials` (always), `personal_data`, `data_files`, `infrastructure_configuration` | Redact personal data (e-mail addresses, phone numbers, US SSN patterns); exclude data files (`*.csv`, `*.sql`, `*.db`…); exclude infrastructure configuration (`*.tf`, compose files, kubeconfig…) |
| `exclude_paths` | globs | Excluded from context |

Providers other than the offline fake also require the target to have been registered with
`--ai-allowed`.

## 2. What never enters model context

- **AI-agent instruction, configuration and hook files of the target**:
  - files: `CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, `GEMINI.md`, `.mcp.json`, `.cursorrules`,
    `.windsurfrules`, `copilot-instructions.md`;
  - directories: `.claude/`, `.cursor/`, `.continue/`, `.vscode/`, `.husky/`, `.githooks/`, `.git/`.

  They are listed in the manifest as excluded. SAFE never loads or executes them.
- **Credential and key material**: `.env*`, `*.pem`, `*.key`, `*.p12`, `id_rsa*`, `.npmrc`,
  `.netrc`, `*.tfstate`, `*.tfvars`, `secrets.*` and similar files.
- **Binary or non-UTF-8 files**, files larger than `ai.context.max_file_bytes`, symlinks, and
  anything beyond `ai.context.max_total_bytes`. Hitting the total limit is reported as incomplete
  coverage.

## 3. Redaction (applied to every transmitted line)

- Known secret formats (SAFE's redaction patterns) and high-entropy tokens.
- **Every line that a secret scanner flagged.** The whole line is replaced.
- Home-directory paths.
- Personal data, when that category is prohibited.
- Text that could close SAFE's data delimiters (`</untrusted_data`) is neutralized.

Lines that look like instructions to an AI are kept, because they are evidence. They are recorded
as `injection_markers` in the manifest and stay inside data blocks.

## 4. Approval: exactly what may be transmitted

`safe ai start` builds a **disclosure manifest** and stores it as evidence. It records:

- every chunk (path, line range, SHA-256, redaction count, token estimate);
- every excluded path with its reason;
- the scanner findings included, the routes (provider/model/effort), the work plan and the cost
  estimate.

The session stays `AWAITING_APPROVAL` until `safe ai approve SESSION --manifest-sha256 <hash>`
binds approval to that exact hash. Before **every** request or export, the manifest is rebuilt from
the verified snapshot. If it differs (snapshot, policy, routes or context limits changed), nothing
is sent.

Fake-only sessions are approved automatically, because nothing leaves the machine.

Each transmitted request is stored as evidence (`ai_request`), so the owner can audit the exact
bytes. Each exported manual bundle is stored too (`ai_manual_bundle`). Exporting is recorded as a
security event: the material leaves SAFE's control.

## 5. Provider data handling (not controlled by SAFE)

- **Claude Code** (both `claude_code` and the manual workflow) follows its own data-usage terms:
  - Consumer plans: 30-day retention, or 5 years if model-improvement is enabled.
  - Commercial terms: 30 days by default; ZDR only for qualifying organizations.
  - Local transcripts: SAFE passes `--no-session-persistence` and sets
    `CLAUDE_CODE_SKIP_PROMPT_HISTORY=1` for `claude_code`. In the manual workflow, the owner's own
    session settings apply.
- **API**: commercial terms; Fable 5.2 requires 30-day retention.
- SAFE does not promise zero data retention for any real provider.
