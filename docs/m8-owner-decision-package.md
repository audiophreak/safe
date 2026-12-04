# M8 consolidated owner decision package (AI live validation and macOS VM)

**Decided 2026-12-04 (owner):** Fable 5.2 preferred for Standard and Deep; Stage A authorized; Stage B deferred; Stage C
prepared with the official SDK (budget USD 20 SAFE ceiling / USD 25 Console limit proposed, **not yet approved**); Tart,
one version-pinned restore image and one disposable macOS environment authorized (120 GiB budget, ≥ 100 GiB free,
8 GiB / 4 vCPU guest, one golden image and one clone). Execution status: docs/m8-live-ai-owner-guide.md and
docs/m8-vm-owner-guide.md.

Two mandatory verification areas cannot be closed without owner decisions:
- real-model AI validation (AC-M4-01/08, the model part of AC-M8-01);
- native macOS runtime testing in a disposable VM (AC-M5-06/17).

Until they are carried out, **M8 is not complete** and SAFE is not ready for v1.0. The decisions below are
recorded as taken; what remains is owner execution (Stage A answers, Stage C budget approval, VM Setup Assistant).

## Decision 1: AI provider path (choose one or more, in order)

| Option | What happens | Billing | Recommendation |
|---|---|---|---|
| 1a. Manual Claude Code (Stage A) | You run prompts SAFE exports in your own Claude Code session and import the results | Your subscription; SAFE initiates nothing | **Yes, first.** Closes AC-M4-01; gives a first recall reading |
| 1b. Automated local Claude Code (Stage B) | SAFE runs the unmodified `claude -p` with your own login | Your subscription | Only if you decide automated use of your subscription login is permitted for your account. Anthropic's documentation does not address this case explicitly (see m8-ai-provider-review §1.1) |
| 1c. Claude API (Stage C) | SAFE calls the API with a key from a dedicated workspace | Metered; capped by a Console spend limit and SAFE's ceiling | **Yes, for the recall measurements.** This is the documented path for automated use |

To authorize, record in SAFE's configuration (CLI only):
- which stages;
- the model per role (Opus 5.5 for Standard, Fable 5.2 for Deep);
- for 1c: `metered_authorization_usd` (suggested 20), `authorized_by` and `authorized_at`, plus the Console
  workspace spend limit you set (suggested USD 25).

Stage caps and stop conditions are in `docs/m8-ai-provider-review.md` §3–4.

**Your preflight, in your own Claude Code session:**
- `/status` shows the intended login method;
- your Claude Code user settings contain no `apiKeyHelper` and no `ANTHROPIC_API_KEY` in `env`.

SAFE does not read or change your Claude configuration.

## Decision 2: macOS VM for native runtime testing

**Host evaluation** (read-only, 2026-12-03):

| Fact | Value | Assessment |
|---|---|---|
| Chip / cores | Apple M5 Pro, 18 cores | Sufficient |
| Memory | 24 GiB; Docker's VM is configured for 8 GiB | An 8 GiB guest fits alongside Docker; host keeps ≈ 8 GiB. Do not run Docker-based dynamic sessions and the VM at the same time |
| Free disk | ≈ 239 GiB | Sufficient for restore image (≈ 18 GiB), golden image (≈ 80 GiB) and one clone, keeping ≥ 100 GiB free |
| Virtualization | `kern.hv_support = 1` | Supported |
| Installed VM tools | None (no tart, UTM or Parallels) | A tool must be chosen and installed into a SAFE-managed directory |

Choose:
1. **Tool:**
   - **tart** (recommended: scriptable, OCI images, CLI); its licence must be reviewed for your use;
   - a small SAFE helper on Apple's Virtualization framework (needs a signed binary with the virtualization
     entitlement);
   - UTM.
2. **Authorization to download:**
   - a version-pinned macOS restore image from Apple (≈ 15–18 GiB), hash-verified;
   - a disk budget of ≈ 120 GiB;
   - one golden image plus one disposable clone at a time.
3. **Guest size:** 8 GiB RAM, 4 vCPUs, 80 GiB disk.

The procedure is in `docs/macos-vm-provisioning.md`: authorization, acquisition, golden image, hardening,
per-assessment clone, validation probes. It needs no `sudo`, no change to macOS security settings and no Apple
Account in the guest.

## Decision 3: residual risks for your acceptance (already recorded)

- R-48 is conditionally accepted in its narrow scope only (`docs/risk-acceptances/R-48.json`, review by
  2027-06-03).
- `cross-spawn` (Windows-only, build-time, in the console toolchain) is tracked until the fixed version
  passes the two-week dependency buffer.

## Recommended single answer

"Authorize Stage A now. Authorize Stage C with USD 20 SAFE ceiling and a USD 25 Console workspace limit for
the AC-M4-08 and AC-M8-01 measurements. Defer Stage B. Authorize tart with one 8 GiB macOS guest and a
120 GiB disk budget."
