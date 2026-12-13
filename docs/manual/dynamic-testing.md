# Dynamic testing

Dynamic testing runs controlled checks against a **SAFE-built, disposable container replica** of your application,
never against your real environment. Every action passes SAFE's policy enforcement point, and exploit validations
need your approval of that exact action.

!!! warning "Scope of dynamic testing in 1.2.0"
    - **Base image.** Replicas are built only `FROM` allowlisted, digest-pinned base images. The 1.2.0 allowlist
      contains one image: `nginxinc/nginx-unprivileged` 1.30.6-alpine with njs, pinned by digest. In practice,
      dynamic testing in 1.2.0 applies to applications that can run on that image, such as SAFE's own reference
      applications, static sites and njs handlers. Extending the allowlist is a code change.
    - **Proposals.** The adaptive loop uses SAFE's **deterministic synthetic proposal provider** (a fixed catalogue
      of bounded probes). Model-directed dynamic testing is not part of 1.2.0 (deferred).
    - **Effectiveness.** Measured on an independently authored replica set: **declaration-assisted** 17/19
      (89.5 %), the accepted mode; autonomous discovery 10/19, below threshold.
    - **No pulling.** SAFE never pulls images. Pulling the pinned base image is your explicit action.

## Prerequisites

```bash
safe runtime check                    # Docker, pinned images, isolation facts, tool availability
safe runtime tools install all        # optional: SAFE-managed headless browser and OWASP ZAP images
safe runtime tools status
```

- **Docker Desktop** must be running.
- **The pinned base image** must be present locally: `safe runtime check` names its exact digest. Pull that exact
  digest yourself with `docker pull`.
- **The browser driver** for browser operations: install SAFE with the `browser` extra.

## Inputs

1. **A completed static assessment** of the target.
2. **A runtime specification** (YAML, schema
   [`runtime-spec`](https://github.com/audiophreak/safe/blob/main/schemas/runtime-spec.schema.json)). It describes:
   - how SAFE builds the replica: the target service, its Dockerfile and port, and synthetic substitutes for its
     dependencies;
   - synthetic identities and environment values (placeholders such as `{token:alice}` that SAFE fills with
     per-environment synthetic values);
   - the endpoints to exercise, rate limits, resource limits, optional TLS and runtime tools.
3. **An authorization manifest v2** naming the replica environment (`isolated_replica`, `disposable`,
   `digest_pinned`, `synthetic_data`), its policy ceiling, approval defaults and any P5 rules
   ([Targets and authorization](targets-and-authorization.md#authorization-manifests)).

Abridged runtime specification (synthetic):

```text
name: example-replica
target_service: {name: app, alias: webapp, port: 8080, dockerfile: Dockerfile}
substitutes:
  - {name: canary, context: canary, alias: canary}
env: {APP_TOKEN_ALICE: "{token:alice}", APP_TOKEN_BOB: "{token:bob}"}
endpoints: ["/", "/search?q=x", "/api/notes/1", "/health"]
max_requests_per_second: 20
```

## Running a session

```bash
safe dynamic start asm_… --runtime-spec replica.yaml --manifest manifest.yaml --policy P4
safe dynamic run dyn_…                 # adaptive rounds in the foreground (Ctrl-C stops dispatch; cleanup runs)
safe approvals list --session dyn_…
safe approvals approve apr_… --confirm <first 12 characters of the binding hash>
safe approvals report-only apr_…       # report the finding without validating it
safe dynamic finish dyn_… --without-pending   # end while validations are pending (they are cancelled)
safe dynamic correlate dyn_…           # link runtime-confirmed findings with static and AI findings
safe runtime recover                   # remove environments left by interrupted sessions
```

## Isolation guarantees (I2)

- **Network.** The replica has no route out. Traffic from SAFE's tools reaches only the replica through SAFE's
  gateway, and destinations are enforced, including redirects, DNS and metadata addresses.
- **Containers.** Containers run unprivileged and read-only where possible, with resource limits (memory, CPU,
  PIDs, tmpfs), and are labelled and owned by this installation.
- **Data.** Only synthetic data and synthetic identities are used. A canary service detects any server-side
  request leaving the replica.
- **Cleanup.** Environments are torn down at the end, and absence is verified. Leftovers from a crash are removed by
  `safe runtime recover` after identity validation.
- **Evidence.** Requests, responses and observations are stored as evidence. A runtime finding is
  `runtime_confirmed` only when SAFE reproduced it under an approved action.

Runtime findings describe the replica, not production. Each finding records the dimensions in which the replica
differs from production (`production_applicability`).
