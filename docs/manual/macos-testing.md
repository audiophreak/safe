# Native macOS testing

## What 1.1.0 provides

| Area | Status |
|---|---|
| **Static checks of native macOS applications and configuration**: Info.plist, entitlements, code signature (`codesign`), launchd jobs, shell scripts; the SAFE-authored macOS native and shell/LaunchAgent baselines | **Supported** (SAFE native checks, ShellCheck, Semgrep) |
| **Swift and Objective-C source rules** (shell execution, fixed temporary paths, symlink-following writes, insecure unarchiving, TLS overrides, hard-coded secrets, weak crypto, secrets in UserDefaults, world-writable permissions, format strings) | **Supported, with measured limits**: 26 of 29 conditions on an independent held-out set, one false positive on hardened code; Objective-C rules are text (regex) rules ([Limitations](limitations.md)) |
| **Native runtime observation** in a disposable macOS VM (isolation I3) | **Supported** through `safe dynamic native-start` / `native-run` (below) |
| Native exploit validation, GUI automation, fuzzing | **Not provided** (deferred) |

## Native runtime sessions

Runtime observation runs the signed `.app` of an **artifact target** inside a fresh clone of a golden macOS image you
provision once (`tools/m8_vm.py provision` in the source checkout explains the one-time Setup Assistant step). Each
session:

1. boots a new clone with no network route, no shared folders and no clipboard, and **verifies that isolation inside
   the guest before the app is copied in** (it stops otherwise);
2. runs typed operations only: install, launch, file-mode and symlink observation under declared paths, process,
   listener and launchd/Mach-service observation, declared synthetic inputs, crash detection;
3. records the evidence, derives findings deterministically, deletes the clone and verifies it is gone.

```bash
safe target add ./MyApp.app --name myapp --kind artifact --attest
safe assess myapp --depth standard
safe dynamic native-start asm_… --native-spec native.yaml --manifest manifest.yaml
safe dynamic native-run dyn_…
```

The manifest must authorize a `macos_native` environment at `isolation_level: I3`, `disposable: true`; anything else
is refused. A native spec names the app, its executable, watch roots and optional symlink probes and inputs (all
inside the guest: `~/`, `/tmp`, `/Users/Shared`):

```yaml
name: myapp
app: MyApp.app
executable: MyApp
launch_seconds: 8
symlink_probes: ["~/Library/Application Support/MyApp/latest.log"]
inputs:
  - name: malformed-settings
    path: "~/Library/Application Support/MyApp/settings.json"
    content: '{"refresh": "not-a-number"'
```

Findings are runtime-confirmed by observation: a world-writable file or LaunchAgent (CWE-732), a fixed temporary path
re-created on relaunch (CWE-377), a write through a planted symlink (CWE-59), a listener on all interfaces
(CWE-1327) and termination on a declared input (CWE-248). Installed launchd jobs and Mach services are reported as
observations. One clone runs at a time, never concurrently with Docker-based sessions.

## Why SAFE does not test on your own Mac

Native runtime testing needs a disposable environment. Running an application under test on your own Mac could:

- change your data, preferences, launch agents or privacy (TCC) settings;
- interfere with your running applications and sessions.

SAFE therefore never runs a native target on the host. It never prompts for or edits privacy settings, and it never
signals processes it did not start.

## Standards

There is no OWASP standard for native macOS desktop applications. The macOS baselines are SAFE-authored control
sets and are labelled as such in every report ([Standards](standards.md#honesty-statement-for-native-macos-applications)).
