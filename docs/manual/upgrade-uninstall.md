# Upgrade and uninstall

## Upgrading

SAFE upgrades in place. On first use, the new version migrates the database to its schema, after writing an
automatic backup of the old one.

1. **Finish or stop running work.** Check `safe status`; then stop the service:

   ```bash
   safe console stop --stop-assessments
   ```

2. **Back up** both private directories ([Backup and recovery](backup-recovery.md)).
3. **Download and verify** the new release (checksums and attestation, as in [Installation](installation.md)).
4. **Install it over the old version:**

   ```bash
   uv tool install --force --python 3.14 ./safe_assessment_framework-<version>-py3-none-any.whl
   safe --version
   ```

5. **Let SAFE migrate and check the result:**

   ```bash
   safe doctor
   safe status
   safe verify asm_…
   ```

   The first command that opens the database migrates it and writes `backups/state-v<from>-<timestamp>.db`. Existing
   assessments keep their state, evidence and pinned configuration.
6. **Reinstall tools if needed.** If `safe tools list` reports a tool unavailable (for example after a Python
   upgrade), reinstall it with `safe tools install`.

**From a pre-release source checkout** (0.1.0.dev1): the installed release uses the same default state and evidence
directories, so the same steps apply. Stop the checkout's service first (`uv run safe console stop`).

The upgrade from a pre-release database, with a populated home, a migration backup, evidence verification and a
rollback, is rehearsed by every release build (`tools/release_dryrun.py`).

## Rolling back

An older SAFE refuses a database migrated by a newer one; it never guesses. To roll back:

1. Stop SAFE: `safe console stop --stop-assessments`.
2. Reinstall the older wheel: `uv tool install --force --python 3.14 ./safe_assessment_framework-<old>-py3-none-any.whl`.
3. In the state directory, set the migrated database aside, together with its `state.db-wal` and `state.db-shm`
   files. Then copy the migration backup `backups/state-v<from>-<timestamp>.db` to `state.db` (mode 0600).
4. Run `safe doctor` and `safe status`.

Work done with the newer version after the upgrade is not in the restored database.

## Uninstalling

SAFE installs no launch agent, changes no system setting and keeps no files outside the locations below.

1. **Stop SAFE and clean up runtime resources:**

   ```bash
   safe console stop --stop-assessments
   safe status
   safe runtime recover
   safe runtime tools remove safe-browser
   safe runtime tools remove safe-zap
   ```

   Run the `runtime` commands only if you used dynamic testing. `safe status` should show no running assessment.
   The pinned base image you pulled yourself stays in Docker until you remove it.
2. **Remove the command:**

   ```bash
   uv tool uninstall safe-assessment-framework
   ```

3. **Decide about your data.** Your assessment evidence may be needed for your records, so SAFE never deletes it for
   you. To remove it, move both directories to the Trash, and empty the Trash when you are sure:

   ```bash
   mv ~/Library/Application\ Support/SAFE ~/.Trash/SAFE-state
   mv ~/SecurityAssessments ~/.Trash/SecurityAssessments
   ```

4. **Remove credentials you created for SAFE.** Delete the Keychain item, if you configured the API provider:

   ```bash
   security delete-generic-password -s "SAFE Anthropic API" -a safe
   ```

   Then revoke the API key in the Claude Console (and delete the dedicated workspace if you no longer need it).

The uninstall procedure is tested with every release candidate in a clean, temporary home
(`tools/release_install_check.py`).
