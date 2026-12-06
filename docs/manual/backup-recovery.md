# Backup and recovery

SAFE keeps everything in two private directories. Back up both together, while SAFE is idle.

| Directory | Content |
|---|---|
| `~/Library/Application Support/SAFE/` | `config.yaml`, `state.db` (plus its `-wal` and `-shm` files), logs, migration backups, imported catalogs, the tools directory (reinstallable) |
| `~/SecurityAssessments/` | Evidence and reports |

SAFE 1.0.0 has no backup command. Use your normal backup (for example Time Machine to an encrypted disk), or copy the
directories yourself.

## Making a consistent copy

1. **Stop all activity.** Run `safe status` and wait for, or stop, running assessments. Then run
   `safe console stop`.
2. **Copy both directories** with their permissions to private, encrypted storage:

   ```bash
   ditto ~/Library/Application\ Support/SAFE /Volumes/Backup/SAFE-2026-12-06/state
   ditto ~/SecurityAssessments /Volumes/Backup/SAFE-2026-12-06/evidence
   ```

3. **Optionally verify the copy** by running `safe verify` against it after a restore test.

The backup contains confidential assessment material: target snapshots, findings and AI exchanges. Never put it on
shared or public storage.

## Automatic database backups

Before SAFE migrates a database that holds data to a newer schema, for example during an upgrade, it writes an
online backup to `backups/state-v<from>-<timestamp>.db` (0600) in the state directory. That backup is what a
rollback restores ([Upgrade and uninstall](upgrade-uninstall.md)).

## Restoring

1. Stop SAFE (`safe console stop`).
2. Put the state directory and the evidence directory back in place, with mode 0700 for the directories and 0600
   for the files.
3. Run `safe doctor`, then `safe verify asm_…` for the assessments you rely on.

## Recovering from interruptions

| Situation | Recovery |
|---|---|
| Crash, sleep or reboot during an assessment | `safe status` marks lost runners; `safe resume asm_…` continues from the last checkpoint |
| A dynamic session's environment left behind | `safe runtime recover` removes environments of ended sessions and SAFE-labelled orphans of this installation, after identity validation |
| A stop whose cleanup could not be verified | The assessment stays `STOPPING` with `cleanup_status: unverified`; check `safe status asm_…`, then stop it again |
| A damaged evidence file | `safe verify asm_…` names it; restore it from backup. SAFE never "repairs" evidence |
