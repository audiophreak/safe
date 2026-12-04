# Future procedure: provisioning a disposable macOS VM (I3) for native runtime testing

**Status: not performed.** The M6 assignment says: "Do not provision or download a macOS VM." Native macOS
runtime testing and exploit validation stay disabled (AC-M5-06/17), and the console shows them as
unavailable. This document records what a future, separately authorized milestone would need. **M8:** the host was
evaluated read-only (Apple M5 Pro, 24 GiB, ≈ 239 GiB free, virtualization supported, no VM tool installed); the
decision is in `docs/m8-owner-decision-package.md` (8 GiB guest, ≈ 120 GiB budget, tool choice).

## Resource requirements (measured or published; verify again before use)

| Resource | Requirement |
|---|---|
| Host | Apple silicon Mac; macOS Virtualization framework (`kern.hv_support = 1`, present on this host) |
| Restore image (IPSW) | ≈ 15–18 GiB download from Apple. Only Apple's signed restore images, version-pinned by build number and checked against Apple's published hash |
| VM disk | ≈ 80 GiB per golden image; clones use APFS copy-on-write (actual growth depends on use) |
| Memory | ≥ 8 GiB per running VM (the host has 24 GiB; Docker's VM uses ≈ 8 GiB) |
| CPU | 4 vCPUs per VM recommended |
| Licensing | The macOS licence permits at most two additional macOS instances per Mac, for development/testing |
| Free disk at decision time | Must exceed restore image + golden image + one clone + SAFE's reserve (≈ 120 GiB recommended) |

## Tool choice (owner decision)

| Option | Notes |
|---|---|
| Apple Virtualization framework via a small SAFE helper | Smallest dependency; requires a signed helper binary with the virtualization entitlement (development signing) |
| `tart` (Cirrus Labs) | Mature CLI for macOS VMs on Apple silicon; images as OCI artifacts; licence must be reviewed for SAFE's use |
| UTM / `utmctl` | GUI-oriented; scripting via `utmctl`; heavier |

Whichever tool is chosen is installed into a SAFE-managed directory: version-pinned, its hash
verified, no `sudo`, no global packages.

## Procedure (to be executed only after explicit owner authorization)

1. **Authorization.**
   - Record the owner's decision: tool, version, download size, disk budget and number of VMs.
   - Verify that free space exceeds the budget.
2. **Acquisition.**
   - Download the pinned IPSW from Apple's catalog: HTTPS, host allowlist, size cap.
   - Verify the published hash and store it in SAFE's private state.
3. **Golden image.**
   - Install macOS unattended where the tool supports it; otherwise follow a recorded manual setup
     with the owner present.
   - Create a non-admin test user with disposable credentials.
   - Do not sign in to an Apple Account. Disable iCloud, telemetry and automatic updates.
   - Install no personal data.
4. **Hardening.**
   - Networking: VM network attachment only to a host-only network, plus a SAFE egress proxy that
     enforces the manifest's destinations (the ADR-0027 relay pattern).
   - No shared folders, clipboard sharing, USB or audio. Snapshot the golden image read-only.
5. **Per assessment.**
   - Clone (copy-on-write) and boot the clone. Verify its identity (disk hash, build, serial
     placeholder).
   - Copy the target artifact in through SAFE's verified transfer, then run the operations.
   - Collect evidence through a one-way channel.
   - Destroy the clone and verify its absence (inventory-first, as for containers).
6. **Validation before enabling I3.**
   - Probes for egress, host access and shared-folder absence must pass.
   - Kill-switch test: a VM that misbehaves is stopped through a validated process identity.
   - Only after that are AC-M5-06/17 re-tested; P4/P5 native validation stays gated by approvals.

## Consequences until then

- Native macOS targets: static analysis plus the read-only preflight only.
- `safe runtime check` and the console's Targets & isolation page list the blockers (virtualization
  framework, missing tool, missing image, disk space).
