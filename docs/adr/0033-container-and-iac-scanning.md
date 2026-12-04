# ADR-0033: Container image, OS package and infrastructure-as-code scanning (TOOL-05)

- **Status:** Accepted for M8
- **Date:** 2026-12-03
- **Relates to:** ADR-0020 (scanner containment), ADR-0021 (scanner selection), TOOL-05

## Context

TOOL-05 requires coverage of:
- application dependencies;
- operating-system packages and container images;
- runtime configuration;
- Dockerfile/Compose and infrastructure as code.

M3 shipped OSV-Scanner (application dependencies) and Syft (SBOM). SBOM generation alone does not satisfy
TOOL-05.

The owner authorized free, version-pinned, integrity-verified, SAFE-managed tools and vulnerability data
within a 3 GiB budget, offline where possible, with no paid service and no external disclosure of
inventories.

## Decision

1. **OS packages and images** (`osv-os` adapter, `scanners/ospkg.py`).
   - SAFE parses the package databases itself, from file contents only and without executing target code:
     - Alpine `lib/apk/db/installed` and Debian/Ubuntu `var/lib/dpkg/status`;
     - `os-release`, either in a root filesystem or inside an OCI image layout;
     - layers applied with whiteout handling and digest verification.
   - It emits a CycloneDX SBOM with distribution PURLs keyed by **source package**, matching OSV's
     distribution advisories.
   - The pinned OSV-Scanner matches the SBOM **offline** against SAFE-managed distribution databases
     (`osv-db-os`: Alpine, Debian, Ubuntu, ≈ 1 GiB), inside the Seatbelt sandbox with no network.
2. **Image runtime configuration.** These checks come from the image config:
   - root user;
   - secret-shaped environment variables;
   - privileged ports;
   - missing health check.
3. **Infrastructure as code** (`semgrep-iac` adapter).
   - The pinned Semgrep runs a pinned subset of the community rules: Dockerfile, Docker Compose, Kubernetes,
     Terraform.
   - SAFE-authored Compose rules cover:
     - privileged services;
     - Docker socket mounts;
     - host namespaces;
     - dangerous capabilities;
     - unconfined profiles.
   - Community Compose rules require a `version:` key; SAFE's rules do not.
4. **Honest outcomes.**
   - These are reported **UNSUPPORTED**, never clean:
     - RPM-based and unknown distributions;
     - targets without an image or root filesystem.
   - A distribution database older than 7 days, or of unknown age, yields **PARTIAL** with the reason.
   - A missing database or rule set yields **UNAVAILABLE**.
5. **Rejected.**
   - Grype: its database exceeds the remaining storage budget at ≈ 3.5 GiB.
   - Trivy: online database updates by default; a second matcher duplicates OSV.

   Both can be reconsidered when budget or offline requirements change.

## Consequences

- **Storage:** tools and data use ≈ 1.9 GiB of the 3 GiB budget.
- **Tests:** `tests/test_m8_containers.py` covers:
  - vulnerable and hardened fixtures;
  - unsupported ecosystems;
  - stale and missing databases;
  - malformed artifacts;
  - scanner failure.
- **Not tested:** RPM, Windows images and non-OCI archive formats.
