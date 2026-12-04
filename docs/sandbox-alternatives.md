# Scanner containment: `sandbox-exec` and its alternatives (M8, §10)

## Current mechanism (ADR-0020)

- Every real scanner run executes under `/usr/bin/sandbox-exec` with a generated deny-by-default Seatbelt
  profile:
  - exec only of pinned tool files;
  - read only the tool, snapshot, inputs and scratch;
  - write only output and scratch;
  - no network.
- Apple marks `sandbox-exec` as deprecated. It remains present and enforcing on the current macOS
  (verified 2026-12-03, Darwin 27.2).

## M8 change: enforcement is verified, not assumed

- `sandbox_available()` now runs an **enforcement probe** once per process. A sandboxed shell must:
  - succeed at a permitted write;
  - fail to write outside the writable path;
  - fail to read a non-allowlisted file;
  - fail to connect to a loopback listener.
- If any forbidden operation succeeds, or the probe cannot run, the scanner capability is disabled with the
  reason. The controller refuses static assessments, and the orchestrator refuses each scanner job (it
  re-probes in the worker).
- `tests/test_m8_sandbox_probe.py` shows the probe passes with the real sandbox. A pass-through stand-in for
  `sandbox-exec` (a future macOS that keeps the binary but stops enforcing) is detected, and static
  assessments fail closed.
- **Unsupported environments fail closed.** Without Seatbelt (Linux, or a missing binary), scanners stay
  disabled and the capability is reported NOT TESTED. SAFE never runs a scanner unprotected.

## Alternatives evaluated

| Alternative | Confinement | Suitability for third-party scanners | Assessment |
|---|---|---|---|
| App Sandbox (entitlements) | Per signed app container | Requires each tool to be a signed app with entitlements; cannot wrap arbitrary pinned binaries | Not suitable |
| Endpoint Security framework | Monitoring and authorization of events | Needs an Apple-granted entitlement and a system extension (installation changes system security configuration) | Not suitable for an unprivileged local tool |
| Separate unprivileged user account | Filesystem permission separation | Creating accounts needs administrator rights (`sudo`), which SAFE must not use | Rejected |
| Linux container (Docker), read-only rootfs, `--network none`, non-root, all capabilities dropped | Namespace and cgroup isolation inside Docker's VM | All current scanners except the macOS-native checks have Linux builds. Adds a Docker dependency; SAFE already verifies container isolation for runtime work (ADR-0024) | **Recommended as the v1.x fallback** for hosts without Seatbelt. Needs digest-pinned images and the same fail-closed isolation verification. Not implemented in M8 |
| Linux micro-VM via Virtualization framework | Hardware virtualization | Strongest isolation; needs a signed helper and image management | Long-term option. Needs the VM work authorized in the decision package |
| `sandbox_init` (private API, same Seatbelt engine) | Same as `sandbox-exec` | Same engine, no deprecation benefit; private API | Rejected |

## Decision

- Keep Seatbelt as the macOS mechanism, with runtime enforcement verification.
- Plan container-based scanner execution as the alternative before Apple removes `sandbox-exec`.
- Removal risk is R-30 in the risk register (updated in M8).
