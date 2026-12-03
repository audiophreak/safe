# ADR-0028: Containerized browser (Playwright over CDP) and OWASP ZAP adapters for isolated replicas

- **Status:** Accepted for M6
- **Date:** 2026-12-02
- **Relates to:** ADR-0018 (capabilities and policies), ADR-0024/0027 (isolation), ADR-0025 (typed operations)

## Context

M5 registered browser and ZAP operations as unavailable. The owner authorized Playwright, one browser
and OWASP ZAP for M6. The conditions were:

- official, version-pinned, integrity-verified installations;
- container execution preferred;
- a 3 GiB budget;
- no unrestricted host, LAN or Internet access during target testing;
- no active scanning under passive authorization.

## Decision

1. **Images built by SAFE**, never pulled at run time, from the digest-pinned base image:
   - `safe-browser`: Alpine `chromium-headless-shell=158.0.8127.36-r0`, a signed APK;
   - `safe-zap`: the ZAP 2.17.0 release zip, checked against the publisher's SHA-256 and unpacked
     with link and traversal refusal, on Alpine `openjdk21-jre-headless`.

   The official ZAP images were rejected: `zap-bare` exists only for amd64, and the arm64
   `zap-stable` image (~1 GB) needs more budget. The image build is the only SAFE build with network
   access, and it runs only during the explicit owner-authorized `safe runtime tools install`.
   Receipts record image ids, package lists and sizes, and an image is used only when its id matches
   its receipt.
2. **One hardened container per action**, inside the environment:
   - created only after the inventory is recorded;
   - statically verified;
   - egress-checked from inside (ZAP checks itself before it starts);
   - removed and verified absent afterwards.

   Tools are refused for production sessions and are unavailable outside isolated replicas.
3. **Browser.** The host runs Playwright, which connects over CDP through the relay to the browser
   container's `127.0.0.1:9222`.
   - Chrome resolves only the target names. Playwright aborts every non-authorized origin and records
     it. Service workers and downloads are blocked.
   - Over HTTPS the browser trusts only the environment's leaf key, through the SPKI list.
   - Operations: `browser.observe` (P2) and `browser.dom_xss` (P3; a benign script canary, confirmed
     by engine reproduction).
4. **ZAP.** SAFE builds the automation plan.
   - `baseline`: requestor, spider (forms neither processed nor posted) and passive scan.
   - `active`: adds `activeScan` at low strength, with one thread and a delay derived from the rate
     limit.
   - `assert_plan_mode` refuses active, fuzz, script and import jobs in passive plans.
   - `zap.active_scan` is P3 + DAST_ACTIVE and is therefore denied under P1/P2 by the policy engine.
   - Alerts become *suspected* findings. A scanner never confirms a finding.
5. **The host browser** (Chrome for Testing headless shell, SAFE-managed directory) exists only to
   validate SAFE's own console on loopback. It is never used against targets.

## Consequences

- AC-M5-02 is met for the browser and ZAP: their containment, the destination restriction and the
  passive/active separation are tested with real containers.
- ZAP does not validate replica certificates (its design). This is contained by the network and
  recorded as a limitation.
- Startup costs: ZAP takes about 25 s per run; each browser action takes a few seconds.
