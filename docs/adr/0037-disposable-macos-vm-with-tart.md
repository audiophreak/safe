# ADR-0037: Disposable native macOS VM (I3) with Tart and a null network

- **Status:** Accepted for M8 (owner authorization 2026-12-04)
- **Relates to:** ADR-0024 (container isolation), AC-M5-06, AC-M5-17, `docs/macos-vm-provisioning.md`

## Decision

- **Backend.** Tart 2.42.0 on Apple's Virtualization framework.
  - Integrity: release digest and checksums, Developer ID signature, notarization.
  - Licence: FSL-1.1-ALv2, internal use; installed into SAFE's tools directory with `TART_HOME` in SAFE storage.
- **Golden image.** A version-pinned Apple restore image (27.2.1, 26B131; Apple's SHA-1 verified, SHA-256 recorded).
  The owner completes Setup Assistant once, without an Apple Account, and installs the Tart guest agent in RPC
  mode only.
- **Per-run clones.** Every assessment runs in a fresh APFS clone, never in the golden image. The clone boots
  headless with no audio, USB, clipboard or shared directories, and its network interface is bound to a datagram
  socket SAFE holds and never forwards (`--net-fd`).
  - Control: only `tart exec` over vsock.
  - Files: in through a tar stream on stdin; evidence out the same way.
- **Isolation gate.** Before any target code runs, the guest must show no IPv4 address, no default route, no
  egress, no DNS, no shared folders, no Apple Account and an RPC-only agent; host-side arguments are checked too.
  Any failure stops the run: it fails closed.
- **Processes and cleanup.** `tart run` processes are signalled only after identity validation. Cleanup verifies
  that the clone has gone from `tart list` and from disk. A crash-recovery sweep removes clones whose owner is gone.
- **Limits.** One golden image and one clone at a time; 8 GiB and 4 vCPUs; at least 100 GiB free; never concurrent
  with Docker-based dynamic sessions.

## Consequences

- **Already validated on real Tart:** the host-side lifecycle (null network: 19 guest frames dropped; verified stop
  and delete; crash sweep of a real orphan).
- **Waiting for the owner's Setup Assistant step:**
  - guest-side isolation checks;
  - the permission preflight (WAITING or READY);
  - the GUI test on SAFE's synthetic native app;
  - reset and crash recovery with a running guest.
- **Exploit validation:** it still needs I3 *and* a per-action approval.
