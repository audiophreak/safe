# The SAFE Console

The SAFE Console is a web interface served by SAFE's own local service on `127.0.0.1`. It is a static export bundled
in the package: there is no separate web server, no Node.js at runtime and no auto-start at login. The console and
the CLI share one engine, so the same checks apply to every action.

## Signing in

```bash
safe console               # start the service if needed and open the browser
safe console --print-url   # print the one-time link (copy it into a browser on this Mac)
safe open                  # a fresh link for a running service
```

The sign-in token travels in the URL fragment: it is never sent to the server in the URL, never logged and never
placed in a Referer header. It is valid once, for two minutes. Sessions expire after `service.session_idle_hours`
without activity; run `safe console` again to sign in.

Open the console as `http://127.0.0.1:<port>/` (or `http://localhost:<port>/`). Other host names are refused
(HTTP 421) to defeat DNS-rebinding attacks.

## Pages

| Page | What you can do |
|---|---|
| **Dashboard** | Active and recent assessments with honest progress: phases and work units, never a fabricated percentage |
| **Targets & isolation** | Registered targets, their identities, AI disclosure policies, runtime prerequisites and isolation reports. New targets only from `targets.api_registration_roots` |
| **New assessment** | Choose a target, depth and disciplines, optional additional targets with roles (an assessment group). Shows the effective plan, including what will be `NOT TESTED` and why |
| **Assessment** | State, phases, live events (they reconnect and replay automatically), findings, evidence, limitations; stop and resume |
| **Findings** | Every finding with its evidence class, severity, severity basis, CWE, location and evidence references |
| **Approvals** | Pending dynamic-testing approvals, each bound to one exact action, with typed confirmation |
| **Dynamic session** | Scope: selected, ceiling and effective policy, the P5 rules, the production restriction, manifest expiry |
| **Reports & release** | The release decision with every reason, policy id and hash; downloads (private or shareable); *Save export with manifest*; *Verify integrity*; recording the decision (typed `RECORD <decision>`) |
| **Risk & remediation** | Risk acceptances (typed `ACCEPT`), reviews and revocations, finding dispositions, remediation verification |
| **Settings** | Model, provider and reasoning effort per role, concurrency, keep-awake, owner identity, stopping the service (typed `SHUTDOWN`) |

The console is keyboard-operable and was audited against WCAG 2.2 AA with automated checks and VoiceOver on macOS.
See the [WCAG audit](https://github.com/audiophreak/safe/blob/main/docs/wcag-2.2-audit.md).

## What the console never does

- It never stores tokens, credentials or evidence in browser storage.
- It offers no free-form filesystem, shell or network operation. Every path is checked by the service.
- It does not decide. The backend re-checks approvals, policy, scope and state for every action.
- It starts no AI inference. AI sessions run from the CLI.
- It cannot change provider enablement, budgets, billing, network settings, registration roots or the release
  policy file. Those stay in `config.yaml`.
- Governance decisions (risk acceptance, release decisions, dispositions) need your authenticated console session
  with CSRF protection. The CLI bearer token, which automation may hold, cannot make them through the API.

## Downloads

Reports downloaded from the console are generated on request and not stored. They are served as attachments with a
sandboxing Content-Security-Policy, so a report never renders inside the console's origin. A *shareable* download
removes local paths, target names, notes and justifications. Review it before sharing.
