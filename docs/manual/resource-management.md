# Resource management

SAFE is built to share your Mac politely: bounded disk use, bounded parallelism, no polling of costly services, and
no system changes.

## Disk

| Setting | Default | Effect |
|---|---|---|
| `storage.assessment_quota_bytes` | 10 GiB | Per-assessment quota (snapshot plus evidence) |
| `storage.preflight_free_multiplier` | 2.0 | An assessment starts only with at least quota × 2 free |
| `storage.free_space_reserve_bytes` | 5 GiB | Below this, new work pauses (`WAITING_FOR_DEPENDENCY`) and resumes when space returns |
| `storage.max_file_bytes` | 50 MiB | Larger target files are skipped in snapshots (recorded) |
| `storage.max_worker_output_bytes` | 1 MiB | Output kept per worker; the rest is counted and discarded |

Approximate footprints:

- SAFE and the application scanners: about 1 GB (`safe tools install --all`: about 2 GB).
- Runtime tool images (browser and ZAP): about 1 GB in Docker.

`safe doctor` reports the free space against these requirements.

## CPU and memory

| Setting | Default |
|---|---|
| `concurrency.max_concurrent_assessments` | 2 |
| `concurrency.max_deep_assessments` | 1 |
| `concurrency.workers_per_runner` | 2 |

Replica containers have per-container limits from the runtime specification (default 128 MB memory, 0.5 CPU,
64 PIDs, 16 MB tmpfs).

## Sleep and power

SAFE never changes energy settings. With `runtime.keep_awake: true`, a dynamic session holds an idle-sleep assertion
(`caffeinate -i -w <pid>`) that ends with the session process. Without it, an assessment interrupted by sleep is
resumable.

## Network

- **Static scans** run without network access, inside the sandbox.
- **Downloads** happen only when you run `safe tools install`, `safe standards import --fetch` or
  `safe runtime tools install`, and always from pinned official sources with verified hashes.
- **AI providers** make network requests only after you enable and authorize a live provider and approve a
  session's disclosure manifest.
- **Polling.** SAFE does not poll paid APIs or external services in the background.

If the network drops during an AI session, the affected request fails and is not retried on included credits.
Resume the session with `safe ai resume` once the network is back.
