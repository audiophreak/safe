# Backup and recovery

SAFE keeps everything in two private directories. Back up both together, while SAFE is idle.

| Directory | Content |
|---|---|
| `~/Library/Application Support/SAFE/` | `config.yaml`, `state.db` (plus its `-wal` and `-shm` files), logs, migration backups, imported catalogs, the tools directory (reinstallable) |
| `~/SecurityAssessments/` | Evidence and reports |

## Backup commands (1.1.0)

```bash
safe backup create /Volumes/Backup/SAFE-2026-12-06
safe backup verify /Volumes/Backup/SAFE-2026-12-06
```

- **create** writes a consistent copy of the database (SQLite online backup, safe while the console runs), the
  configuration, the imported standards catalogs and all evidence into a **new** private directory (0700/0600), with a
  SHA-256 manifest. The destination must be outside SAFE's own directories. The CLI token and the reinstallable tools
  are not copied.
- **verify** checks every file against the manifest and the database's integrity; it fails if anything changed.
- The backup contains confidential assessment material: target snapshots, findings and AI exchanges. Keep it on
  private, encrypted storage.

## Restoring

```bash
safe console stop
safe backup restore /Volumes/Backup/SAFE-2026-12-06
```

You type `RESTORE` to confirm. SAFE refuses while the console or an assessment runs, and refuses a backup that does
not verify. Your current database, configuration, catalogs and evidence are **moved** to
`<state>/quarantine/before-restore-<time>/`, never deleted. Run `safe verify asm_…` for the assessments you rely on
afterwards. Emptying the quarantine is your own decision.

## Controlled deletion

```bash
safe assessment purge asm_…
```

You type the assessment ID to confirm. A finished assessment's evidence is moved to `<state>/quarantine/`; its record
stays and is marked purged (`safe verify` reports it as purged). The action is recorded in the governance audit.

## Automatic database backups

Before SAFE migrates a database that holds data to a newer schema, for example during an upgrade, it writes an
online backup to `backups/state-v<from>-<timestamp>.db` (0600) in the state directory. That backup is what a
rollback restores ([Upgrade and uninstall](upgrade-uninstall.md)).

## Recovering from interruptions

| Situation | Recovery |
|---|---|
| Crash, sleep or reboot during an assessment | `safe status` marks lost runners; `safe resume asm_…` continues from the last checkpoint |
| A dynamic session's environment left behind | `safe runtime recover` removes environments of ended sessions and SAFE-labelled orphans of this installation, after identity validation |
| A stop whose cleanup could not be verified | The assessment stays `STOPPING` with `cleanup_status: unverified`; check `safe status asm_…`, then stop it again |
| A damaged evidence file | `safe verify asm_…` names it; restore it from backup. SAFE never "repairs" evidence |
