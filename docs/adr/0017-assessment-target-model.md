# ADR-0017: Assessment target model, environments and multi-target correlation

- **Status:** Accepted as design (owner requirements amendment, 2026-12-01); schemas M2, implementation M3–M5
- **Date:** 2026-12-01

## Context

M0/M1 model a target as a registered source repository. The owner requires assessments of
immutable revisions, executables, container images, isolated replicas of deployed releases,
staging, explicitly authorized production, and isolated native macOS applications — and
correlation of evidence across several targets in one assessment.

## Decision

1. Targets are typed **target identities** with kind-specific immutable identity fields (commit,
   artifact SHA-256, image manifest digest, code signature facts, runtime fingerprint), linked to an
   assessment with a role (source, build, runtime, reference).
2. Evidence always names the target identity it came from; cross-target links are explicit
   **correlation** records with a basis (provenance_verified, digest_equal, version_match, declared).
3. Every runtime target records **environment differences** against its reference along fixed
   dimensions, and runtime findings carry a **production applicability** rating.
4. For deployed containerized applications the default runtime target is an **isolated replica
   of the exact deployed release** (digest-pinned, synthetic data, disposable credentials, mocked
   integrations, restricted network).
5. Native macOS runtime targets carry an **isolation level I0–I3**; process supervision and
   separate processes (I0/I1) are never called security isolation; exploit validation requires a
   disposable VM (I3).
6. Runtime target identity is re-verified before runtime actions; a mismatch blocks them.

## Consequences

- Reports can state exactly what was tested and how far results transfer to production.
- More configuration for the operator; the console pre-fills replica-first defaults.
- Details: [targets-and-testing-policies.md](../targets-and-testing-policies.md) §2, §6.

## Amendment (2026-12-02, owner)

Runtime identity is revalidated immediately before each action (TGT-09); replica–production
configuration comparisons record each value's source or `unknown` (TGT-10); disposable
environments follow a recorded provision/snapshot/reset/recover/cleanup lifecycle (ENV-01…05, §2.7).
