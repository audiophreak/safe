# M8 native macOS VM (I3): owner guide

- **Status, 2026-12-04:** provisioned by the owner and validated. Isolation was verified inside the guest, and the AC-M5-06/17
  exercise passed (`test_real_vm_exercise`). Nothing needs repeating. Run `provision` again only to rebuild the
  golden image.

## What is already done (verified 2026-12-04)

| Step | Evidence |
|---|---|
| Host measured | Apple M5 Pro, 24 GiB RAM; ≈ 214 GiB free before the image, ≈ 188 GiB free after the golden image (≥ 100 GiB kept free) |
| Tart 2.42.0 installed in SAFE's tools directory | SHA-256 matches the GitHub release digest and the checksums file. Developer ID signature from Cirrus Labs (team 9M2P8L4D89), notarized. Licence: FSL-1.1-ALv2, which permits internal use; SAFE does not redistribute Tart |
| Restore image | macOS 27.2.1 (26B131) from Apple's restore-image catalog. SHA-1 matches Apple's published value; SHA-256 recorded. 23.8 GiB, in SAFE-owned storage |
| Golden image | `safe-golden`: 4 vCPUs, 8 GiB, 80 GB disk (27 GB used). Never used directly for assessments |
| Tart guest agent 0.15.0 | Digest verified; Developer ID signature from Cirrus Labs. Installed only in RPC mode (`tart exec` over vsock), without the clipboard agent |
| Host-side lifecycle on real Tart | Headless clone booted on SAFE's null network (the guest's 19 frames were all dropped); verified stop and delete; a real orphaned VM was killed after identity validation and removed by the crash-recovery sweep |

## Your step (about 15 minutes, once)

1. **Start provisioning.** Make sure no SAFE dynamic (Docker) session is running, then:

   ```bash
   bash ~/Claude/safe-m8-vm.sh provision
   ```

   A window opens with the golden macOS VM. Its network is Tart's default NAT, for provisioning only;
   assessment clones never get it.
2. **Setup Assistant.**
   - Choose your country and keyboard.
   - **Skip "Sign in with Apple Account"** (choose "Set Up Later", then "Skip").
   - Create a local account (for example `safe`) with a disposable password. You need it twice: in step 3 and for
     automatic login. Do not reuse a real password.
   - Decline location services, analytics, Siri and Screen Time.
3. **Install the guest agent.** In the guest, open Terminal and run:

   ```bash
   sudo sh "/Volumes/My Shared Files/safe-provision/install-in-guest.sh"
   ```

   The script:
   - verifies the agent's hash and signature, then installs it (RPC only);
   - turns off sleep, screen lock, automatic updates and Spotlight indexing;
   - asks for the guest password once more to enable automatic login.
4. **Permissions (optional).** Only if you want SAFE's GUI test to run: in the guest, open System Settings ›
   Privacy & Security, and add `/usr/local/bin/tart-guest-agent` to two lists (use "+", then Command-Shift-G to
   type the path):
   - **Device Control and Data Access.** This is macOS 27's name for the permission earlier releases called
     "Accessibility" (the same privacy service, `kTCCServiceAccessibility`). SAFE's preflight still reports it as
     "Accessibility".
   - **Screen & System Audio Recording** (earlier releases: "Screen Recording").

   These names were checked against macOS 27.2.1's own System Settings strings on 2026-12-04.

   Without this step, SAFE reports `WAITING` with the missing permissions (AC-M5-06). It never prompts and never
   edits privacy settings itself.
5. **Shut down** the guest (Apple menu › Shut Down). The script then continues automatically. It proves isolation
   on a fresh clone with **no network**:
   - no address or route, no egress, no DNS;
   - no shared folders and no Apple Account;
   - the agent running in RPC-only mode.

   It then runs the AC-M5-06/17 exercise on SAFE's synthetic native app:
   - permission preflight;
   - runtime observation of its unauthenticated listener and world-writable file;
   - the GUI test;
   - reset from the golden image;
   - crash recovery;
   - verified cleanup.

The script prints the upload-safe report path. The private report and screenshot go to
`~/SecurityAssessments/planning/m8-native-vm/`.

## Limits and guarantees

- **Capacity.** One golden image and one disposable clone at a time. The guest has 4 vCPUs and 8 GiB of memory.
  The script refuses to run while SAFE Docker environments are active.
- **Host.** No `sudo`, no change to SIP, Gatekeeper or any other host security setting, and no Apple Account in
  the guest.
- **Guest isolation.** No shared folders, clipboard, USB or audio during assessments. Files go in through the
  agent (tar over stdin); evidence comes out through the agent.
- **Network.** Provisioning used NAT only while the golden image was open. Each assessment clone's network is a
  socket SAFE holds and never forwards. The isolation checks run before any target code, and a failed check stops
  the run.
- **Removal.** To remove everything afterwards, delete the single SAFE-owned folder
  `~/Library/Application Support/SAFE/vm` (about 50 GiB) after confirming that no SAFE VM is running
  (`bash ~/Claude/safe-m8-vm.sh` prints the status).
