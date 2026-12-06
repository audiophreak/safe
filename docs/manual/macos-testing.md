# Native macOS testing

## What 1.0.0 provides

| Area | Status |
|---|---|
| **Static checks of native macOS applications and configuration**: Info.plist, entitlements, code signature (`codesign`), launchd jobs, shell scripts; the SAFE-authored macOS native and shell/LaunchAgent baselines | **Supported** (SAFE native checks, ShellCheck, Semgrep) |
| **Native runtime testing** in a disposable macOS VM (isolation class I3) | **Not available through `safe dynamic`.** A session for a `macos_native` environment is refused with a message pointing to `safe runtime check` |

### About the I3 VM validation

During M8, SAFE's VM lifecycle was validated end to end with repository tooling (`tools/m8_vm.py`, source checkout
only). The tooling used Tart and a golden macOS image provisioned once by the owner. It exercised:

- verified isolation on a fresh clone with no network: no address, route, DNS or shared folders, and no Apple
  Account;
- permission preflight, runtime observation of a synthetic native app, a GUI test, reset from the golden image and
  crash recovery;
- verified cleanup.

This proves the isolation and lifecycle controls (AC-M5-06/17), but the CLI does not provision VMs or run native
dynamic sessions in 1.0.0. Treat native runtime testing as unavailable.

## Why SAFE does not test on your own Mac

Native runtime testing needs a disposable environment. Running an application under test on your own Mac could:

- change your data, preferences, launch agents or privacy (TCC) settings;
- interfere with your running applications and sessions.

SAFE therefore never runs a native target on the host. It never prompts for or edits privacy settings, and it never
signals processes it did not start.

## Standards

There is no OWASP standard for native macOS desktop applications. The macOS baselines are SAFE-authored control
sets and are labelled as such in every report ([Standards](standards.md#honesty-statement-for-native-macos-applications)).
