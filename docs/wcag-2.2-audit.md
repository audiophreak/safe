# SAFE Console: WCAG 2.2 Level AA audit (M8, UI-10)

- **Date:** 2026-12-03.
- **Scope:** the real production export served by `safe serve`: all 12 routes, populated with synthetic data.
- **Not in scope:** visual redesign. The owner accepted the visual design for v1.0 development (D8).
- **Not a certification:** this is an audit statement, not a conformance claim by a third party.

## Method

1. **Automated** (`tests/test_m8_wcag.py::test_console_wcag22_aa_automated`).
   - Tool: axe-core 4.14.1, the version pinned in `console/package-lock.json`.
   - Rule tags: `wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa`, `wcag22aa`.
   - Coverage: every route, light and dark colour schemes, viewport widths 1280 and 320 CSS px, giving 48
     page states.
   - Results go to `m8-wcag-axe.json` in the validation log directory.
2. **Scripted manual checks** (`test_console_keyboard_focus_and_reflow`). On every route at 1280 and 320 px:
   - 2.4.1: the first Tab reaches a working "Skip to main content" link;
   - 2.1.1, 2.1.2: Tab moves through at least 5 controls without a trap;
   - 2.4.7: every focused element has a visible focus indicator;
   - 2.4.11: no focused element is outside the viewport or covered by another element;
   - 1.4.10: no horizontal page scrolling at 320 px;
   - 3.1.1: `lang="en"`.
3. **Manual review** of the source and the rendered pages for criteria that automation cannot decide. Results
   are below.

## Defects found and fixed (no redesign)

| Finding (axe rule / SC) | Pages | Fix |
|---|---|---|
| `color-contrast` (1.4.3): light-mode status badge text (ok, warn, bad, info) and muted text below 4.5:1 on tinted backgrounds | 20 page states | Darkened the light-mode `--ok`, `--warn`, `--destructive`, `--info` and `--muted-foreground` tokens; hues unchanged |
| `dlitem` (1.3.1): key–value rows rendered `<dt>`/`<dd>` outside a `<dl>` | 28 | `Kv` now renders a `<dl>` |
| `scrollable-region-focusable` (2.1.1): wide tables at 320 px scroll but could not be reached by keyboard | 6 | Table scroll containers are focusable (`tabIndex=0`) |
| `target-size` (2.5.8): stacked checkboxes closer than 24 px | 2 | Checkboxes and radios get a 16 px box with 4 px spacing (spacing exception) |
| 1.4.10 reflow: cards and fieldsets forced the page to 505 px at 320 px | 2 | Cards and grid items may shrink (`min-w-0`); fieldsets no longer use `min-inline-size: min-content` |
| 2.4.1 bypass blocks: no skip link (landmarks only) | all | "Skip to main content" link; `<main id="main">` |

**After the fixes:** 48/48 page states have 0 axe violations, and every scripted check passes.

## Manual criteria (review result)

| SC | Result | Basis |
|---|---|---|
| 1.1.1 Non-text content | Pass | Icons are decorative next to text labels; icon-only buttons have `aria-label` (theme toggle) |
| 1.3.1 Info and relationships | Pass | Headings per card, labelled form fields (`Field`/`htmlFor`), fieldsets with legends, table headers, landmarks |
| 1.4.1 Use of colour | Pass | Badges carry text ("runs", "not tested", "NO-GO"), not colour alone |
| 1.4.4 Resize text / 1.4.12 Text spacing | Pass (reviewed) | Relative units throughout, and no fixed-height text containers except scrollable lists. Not separately automated |
| 1.4.13 Content on hover | Pass | Only native `title` tooltips; no custom hover content |
| 2.2.1 Timing adjustable | Pass | No time limits on user input. Launch links are one-time sign-in tokens, not page timeouts |
| 2.4.2 Page titled / 2.4.6 Headings | Pass | One `h1` per page, card headings `h2` |
| 2.4.3 Focus order | Pass | DOM order matches visual order (scripted Tab walk) |
| 2.5.3 Label in name | Pass | Visible labels are the accessible names (E2E tests select by label) |
| 2.5.7 Dragging movements | N/A | No drag interactions |
| 3.2.6 Consistent help | Pass | No help mechanism. Navigation is identical on every page |
| 3.3.1 Error identification / 3.3.3 Suggestion | Pass | Backend errors shown as text notices with code and message |
| 3.3.7 Redundant entry | Pass | The wizard keeps entered values while reviewing the plan |
| 3.3.8 Accessible authentication | Pass | Sign-in uses a one-time link from `safe open`. No password, puzzle or memory test |
| 4.1.2 Name, role, value | Pass | Native controls. Status messages use text |
| 4.1.3 Status messages | Pass (M8 follow-up, 2026-12-04) | Notices were inserted with `role=status`/`alert`, which screen readers (VoiceOver in particular) do not reliably announce, and other asynchronous updates had no live region. The shell now renders two persistent live regions (polite, assertive). Notices, the plan being ready and assessment state changes are announced through them. `test_status_messages_reach_the_persistent_live_regions` verifies this. Corrected detail: the earlier row said notices had no role; they had one, but its insertion was unreliable |

## Practical VoiceOver check (owner, about 10 minutes)

**Result, 2026-12-05 (owner-attested): all seven checks PASS, no defects observed.** The checks were run with
VoiceOver and Safari on the host Mac. An initial VoiceOver audio problem was resolved before the checks and was not
related to SAFE. This closes the practical part of UI-10. Repeat the checks only after a change that materially affects
accessibility, or to confirm a reported defect.

**Environment.**
- The **host Mac** with **Safari** and VoiceOver. Not the native macOS assessment VM, which is an isolated, network-less
  test environment for target applications.
- Safari is named explicitly because the default browser may be another one.

**Preparation (synthetic data only; nothing else to configure).**
1. If SAFE has not been initialised yet, run `uv run safe init`.
2. Create a small synthetic Git repository, for example `~/Projects/example-app` containing one commit of `app.py`.
3. Register it: `uv run safe target add ~/Projects/example-app --name example-app --attest`.
4. Optionally, create a finished simulated assessment: `uv run safe assess example-app --simulate`.

For check 6, start a new simulated assessment from **New assessment** in the console, so that its state changes
happen while you listen. Simulated assessments perform no security analysis and are labelled as such.

**Launch the console in Safari** (from the repository directory):

```bash
cd ~/Developer/application-security-framework
open -a Safari "$(uv run safe console --print-url)"
```

**Checks.** Turn on VoiceOver with Command-F5.
1. The console opens in Safari through the command above.
2. Press Tab once. "Skip to main content" is announced; activating it moves into the page content.
3. Open the VoiceOver rotor (VO-U). Headings and landmarks (navigation, main) are listed for each page.
4. On **New assessment**, choose a target. After a moment "Plan ready for …" is announced without moving focus.
5. Register a target with an invalid path. The error is announced at once.
6. Open a running simulated assessment. A state change ("Assessment state is now …") is announced.
7. Each form control is read with its label. Tables are read with their column headers.

Record the result in the ledger (PROJECT-STATUS.md).

## Not tested

- Assistive technology: one owner-performed VoiceOver and Safari pass on macOS (2026-12-05, all seven checks pass). No other screen readers (for example NVDA or JAWS), no other browsers with VoiceOver, and no testing by users with disabilities.
- No Windows high-contrast or forced-colours mode.
- No 200 % browser zoom other than the 320 px reflow check, which is equivalent to 400 % at 1280 px.
