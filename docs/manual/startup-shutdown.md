# Startup and shutdown

SAFE has no background daemon that starts at login. Nothing runs until you start it, and stopping the service never
loses work.

## Processes

| Process | Started by | Role |
|---|---|---|
| Local service | `safe console` or `safe serve` | Serves the SAFE Console and the local API on `127.0.0.1` |
| Assessment runner | `safe assess`, `safe resume` | One per active assessment, in its own process group. It keeps running when the service stops |
| Workers | the runner | Scanner and analysis work units, sandboxed, each with identity checks and heartbeats |
| Dynamic executor | `safe dynamic run` | Drives one dynamic session against an isolated replica |

SAFE signals only processes it started, and only after validating their identity (PID, start time and process
group). It never signals a process by name.

## Start

```bash
safe console               # start the service if needed and open the console with a one-time sign-in link
safe console --print-url   # print the link instead of opening a browser
safe serve --detach        # start only the service, in the background
safe serve                 # run the service in the foreground (Ctrl-C stops it)
```

The default port is `48765` (`service.port`). If the port is taken, SAFE reports the conflict with exit code 6;
use `--port` or change the configuration.

## Stop

```bash
safe console stop                     # stop the service; assessments continue in their own processes
safe console stop --stop-assessments  # also request a graceful stop of active assessments
safe shutdown                         # same as `safe console stop`
safe stop asm_…                       # stop one assessment: no new work, workers end gracefully, then forcibly
```

A stopped assessment can be resumed from its last checkpoint with `safe resume asm_…`.

## Status

```bash
safe status --service      # the local service
safe status                # all assessments
safe status asm_…          # one assessment: state, phases, limitations, cleanup (--watch to follow)
safe logs asm_… --follow   # its redacted event log
```

`safe status` first reconciles: runners that disappeared (crash, sleep, reboot) are marked `INTERRUPTED`, and their
assessments can be resumed.

## Sleep, restart and reboot

- **Closing the browser** changes nothing. Assessments run in their own processes.
- **Sleep.** Optionally, SAFE holds an idle-sleep assertion during dynamic sessions (`runtime.keep_awake: true`,
  using `caffeinate -i` tied to the session process). It changes no system setting. If the Mac sleeps anyway, work
  continues on wake, or the runner is found missing and the assessment becomes `INTERRUPTED`.
- **Reboot.** Nothing restarts automatically. After a reboot, run `safe status` (it marks lost runners), then
  `safe resume asm_…` for interrupted assessments and `safe runtime recover` to remove any leftover dynamic
  environment.
