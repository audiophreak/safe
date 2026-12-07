# Tutorials

These tutorials use a synthetic placeholder repository, `~/Projects/example-app`. Replace it with a repository you
own or are authorized to assess.

## 1. A static assessment from start to report

```bash
safe target add ~/Projects/example-app --name example-app --attest
safe plan example-app --depth standard                 # what will run, and what will be NOT TESTED
safe assess example-app --static --depth standard --wait
safe status asm_…
safe scans list asm_…                                  # every scanner run and its outcome
safe findings list asm_…
safe report asm_… --format html,md
safe gate evaluate asm_…
safe verify asm_…
```

**What to look at.**

- The assessment's limitations (`safe status`): missing scanners or skipped disciplines.
- Findings by evidence class: established findings are the ones that can block a release.
- The release decision's reasons. Expect `CONDITIONAL GO` or `INSUFFICIENT EVIDENCE` for a static-only assessment:
  coverage is incomplete by design.

## 2. An AI-assisted review with the manual workflow

This uses your own Claude Code session. SAFE sends nothing itself.

```bash
safe ai policy set example-app --mode authorized_private_code --authorized-by "your name" --authorized-at 2026-12-06T12:00:00Z
safe ai start asm_… --provider manual --depth standard
safe ai manifest ais_…                                 # review exactly what would be disclosed
safe ai approve ais_… --manifest-sha256 <hash shown by the manifest command>
safe ai export ais_…                                   # writes a private request bundle with instructions
```

1. In a new, empty directory, start Claude Code. For each request in the bundle, use the requested model and effort
   in a fresh conversation, and save the JSON answers in the result format the bundle describes.
2. Import the answers, then look at the results:

   ```bash
   safe ai import ais_… result.json
   safe ai status ais_…
   safe ai findings ais_…
   ```

3. A standard or deep session needs a second round: the threat model and the challenge are exported once the first
   answers are imported. Export and import again until `safe ai status` shows every unit settled.

AI findings appear with their engine-assigned status, and their severity shows its basis (rubric or proposal).
Treat them as hypotheses to review ([Findings and severity](findings.md)).

## 3. Accepting a risk and verifying a fix

```bash
safe gate evaluate asm_…
safe risk accept asm_… --ref static:<fingerprint> --justification "Internal tool, not reachable from outside." --compensating none --residual-risk "Low: internal network only." --expires 2027-03-01T00:00:00Z --review-by 2027-02-01T00:00:00Z
safe findings disposition asm_… static:<other-fingerprint> fix_claimed --reason "Input now validated."
safe assess example-app --static --wait               # after committing the fix
safe remediation verify rem_… --with asm_…
```

The acceptance makes at best `CONDITIONAL GO` and binds to this exact version. The fix becomes `fixed_verified` only
if the scanner that found it ran successfully on the changed version and no longer reports it.

## 4. A dynamic session against a replica (advanced)

Dynamic testing in 1.1.0 builds replicas only from the allowlisted base image, so this tutorial applies to
applications that run on it ([Dynamic testing](dynamic-testing.md)). You need Docker Desktop, the pinned base
image, a runtime specification and an authorization manifest v2.

```bash
safe runtime check
safe dynamic start asm_… --runtime-spec replica.yaml --manifest manifest.yaml --policy P4
safe dynamic run dyn_…
safe approvals list --session dyn_…
safe approvals approve apr_… --confirm <first 12 characters of the binding hash>
safe dynamic run dyn_…
safe dynamic correlate dyn_…
safe runtime recover
```

Read each approval request before approving: it names the exact operation, target, environment and manifest, and it
binds to them.
