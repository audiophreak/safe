# Claude Code integration

SAFE works with Claude Code in one supported way in 1.0.0: the **manual workflow**, in which you run SAFE's
exported requests in your own Claude Code session.

| Mode | Status in 1.0.0 |
|---|---|
| **Manual workflow** (`safe ai export` / `safe ai import`): you answer the requests in your own interactive session under your own plan | **Supported.** Results are recorded as operator-declared |
| **Automated** `claude -p` started by SAFE on your subscription sign-in (`claude_code` provider) | **Not supported.** The adapter exists in the code but stays disabled: Anthropic's documentation directs product automation to API keys and does not address a local tool that runs `claude -p` for its owner. Do not enable it |
| **Official API** with an API key | Use the `anthropic_api` provider instead ([AI providers](ai-providers.md)) |

## What SAFE never does with Claude Code

- It never reads, stores, forwards or extracts your Claude credentials, OAuth tokens or credential stores.
- It never changes your Claude account, sign-in state, global settings or subscription.
- It never loads a target's `.claude/` directory, `CLAUDE.md`, `.mcp.json`, hooks or agent settings. That content
  is untrusted data.
- It does not claim that Anthropic has approved its Claude integration.

## Using the manual workflow well

1. **Prepare the session.** Start Claude Code in a new, empty directory, not in the target repository, and grant it
   no tools. Each exported request contains all of its material.
2. **Check the sign-in.** `/status` should show your subscription sign-in and no active API key.
3. **Answer each request.** For every request, choose the requested model and effort (`/model`, `/effort`). Use a
   fresh conversation (`/clear`) for each request, so the answers stay independent; a shared conversation is
   accepted but recorded as a deviation.
4. **Refusals.** If the model refuses or a safety classifier stops the answer, record the refusal. Do not reword
   the request.
5. **Import.** Write the result file in the format the bundle describes and import it with `safe ai import`. SAFE
   refuses a declared model that differs from the requested one, results for another session, duplicates and
   schema failures.

SAFE cannot verify which model actually answered a manual request. Manual results are therefore labelled
operator-declared in every report.
