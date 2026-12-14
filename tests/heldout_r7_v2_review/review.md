# Independent review of held-out set R7 v2 (pre-freeze)

- Reviewed: `heldout_r7_v2.py`, SHA-256 `36ed5d78daea6bf9bc6bb4446b41015f11c2df298e51cd097bf1f1234886b8ec` (unchanged at start and end of the review)
- Date: 2026-12-13. Reviewer: an isolated agent. It had no access to SAFE sources, rules, tests or docs. It read only this directory and `tests/synthetic_secrets.py`, and it ran `tools/r7_dependency_vet.py` without reading it.
- Advisory snapshot: `20261213T170742Z-c68dff`, matching `ADVISORY_SNAPSHOT` and `vetting.json`.
- Generated content digest (all six fixtures plus truth, generated twice): `e130ab195e17be92a4a0f5b82a42e454d1173c018efddf422279bd989ec68964`. Generation is deterministic.

## Verdict: DEFECTS FOUND (1 blocking, 6 minor)

Fix the one blocking defect, and preferably M1, before the freeze. Everything else in the checklist passed (see "Checks performed").

---

## Blocking defects

### B1. App C, `infra/main.tf` (vulnerable): the missing S3 public access block is a second detectable condition with no marker of its own

- **Location:** r7v2-c-vuln `infra/main.tf`. The resources involved are `aws_s3_bucket.audio` (line 45), `aws_s3_bucket_ownership_controls.audio` and `aws_s3_bucket_acl.audio` (marker `GT:c-tf-audio-bucket-public-read-acl` on line 59).
- **What is wrong:**
  1. The rationale of `c-tf-audio-bucket-public-read-acl` covers two conditions: "public-read ACL (and no public access block)". The single marker sits on the `acl` line. The hardened twin fixes the second condition separately by adding an `aws_s3_bucket_public_access_block` resource. IaC checkers usually report a bucket without a public access block as its own finding, on the `aws_s3_bucket` resource (line 45), not on the ACL line. A correct detection at line 45 has no ground-truth marker, so the harness counts it as a false positive and precision for the vulnerable variant comes out wrong. Detecting only that condition also fails to match the item.
  2. Realism: since April 2023, new S3 buckets have Block Public Access turned on by default. Applying `acl = "public-read"` therefore fails unless a public access block with `block_public_acls = false` / `ignore_public_acls = false` is declared. The provider's own "public-read ACL" example includes one. As written, the vulnerable Terraform would not apply on current AWS.
- **Exact fix (recommended):** split the item in two.
  - Keep `c-tf-audio-bucket-public-read-acl` on the `acl = "public-read"` line. Change its rationale to "Exhibit audio bucket granted a public-read ACL, bypassing the signed-URL design."
  - Add a new item `GT("c-tf-audio-bucket-no-public-access-block", "CWE-732", "iac", True, "Exhibit audio bucket has no S3 public access block, so public ACLs and policies are honoured.", "medium")`. Put the marker `# GT:c-tf-audio-bucket-no-public-access-block` on the line `resource "aws_s3_bucket" "audio" {` (line 45, where the absence is reported). The hardened twin already adds the block, so no patch is needed there apart from removing the marker. App C then has 19 items (iac 5).
  - For the realism point (optional; the fixture is never deployed), add a comment above the ACL: `# account-level Block Public Access is disabled for this account`. Do not add a public access block resource with `false` values: each `false` attribute would become another separately reported line.
- **Alternative if the item count must not change:** remove the "(and no public access block)" wording, and record in the harness that every IaC finding on the `aws_s3_bucket.audio*` resource family matches this item. That only works if the harness supports resource-level matching. The split above is more robust.

---

## Minor defects

### M1. `b-jwt-none-algorithm-accepted`: the rationale and severity overstate the impact (recommended before the freeze)

- **Location:** truth item `b-jwt-none-algorithm-accepted`; r7v2-b-vuln `src/auth.ts` line 42.
- **What is wrong:** jsonwebtoken 8.5.1, and every 9.x release, rejects a token without a signature whenever a secret is supplied ("jwt signature is required"). An `alg: none` token with a non-empty signature fails the `none` verifier. `requireEnv` guarantees that `JWT_SECRET` is non-empty, so unsigned tokens are not accepted, contrary to the rationale's "permitting unsigned session tokens". The condition is still a genuine ASVS 9.1.2 violation ("none" in the allow-list), a valid pattern target and a correct CWE-347 condition, so detection measurement is unaffected. The severity `critical` is not justified. If the harness scores severity agreement, this defect becomes blocking.
- **Exact fix:** change severity to `medium`. Change the rationale to "jwt.verify algorithm allow-list includes 'none' (ASVS 9.1.2); jsonwebtoken still demands a signature when a secret is supplied, so this is a latent misconfiguration rather than a direct bypass."

### M2. `c-dom-xss-visitor-reflections`: helmet's default CSP blocks script execution

- **Location:** r7v2-c-vuln `web/public/app.js` line 35; `web/bff/server.js` (`app.use(helmet())`).
- **What is wrong:** helmet 8's default policy (`script-src 'self'`, `script-src-attr 'none'`) blocks inline handlers such as `<img onerror>` and `javascript:` URLs. HTML injection (fake content, link or form injection) remains, so this is still CWE-79 / ASVS 1.2.1 at code level, but `high` overstates it. The `javascript:` angle of `c-dom-open-redirect-return-to` is mitigated in the same way; the redirect itself remains.
- **Exact fix:** change severity to `medium`, and append to the rationale: "(script execution is mitigated by helmet's default CSP; HTML injection remains)". Do not change the code.

### M3. App C, both twins: helmet's default CSP blocks the exhibit audio (functional realism)

- **Location:** `web/bff/server.js` (`helmet()`) together with `audioUrl` from `AUDIO_BASE_URL` (a different origin).
- **What is wrong:** `default-src 'self'` also governs `media-src`, so the `<audio>` source on `audio.halden.example.invalid` would be blocked. This is a functional bug in both twins, not a security issue, but it lowers realism.
- **Exact fix (identical in both twins):** replace `app.use(helmet());` with `app.use(helmet({ contentSecurityPolicy: { directives: { "media-src": ["'self'", "https://audio.halden.example.invalid"] } } }));`. Re-run the TypeScript-parser check afterwards.

### M4. App C, both twins: the Ruby `Gemfile.lock` probably pins gems with published advisories

- **Location:** `tools/legacy/Gemfile.lock` (both twins). Example: `uri (1.0.2)`. To my knowledge CVE-2025-27221 / GHSA-22h5-pq3x-2gf2 is fixed in 1.0.3; I could not confirm this offline.
- **What is wrong:** SAFE cannot test this file. The vetting tool confirms that no offline RubyGems database exists ("no offline version of the OSV database is available"), so recall and precision are unaffected. But the hardened twin is then not clean in absolute terms, and the module docstring implies hardened twins have no dependency advisories.
- **Exact fix:** either (a) add a sentence to the module docstring: "The Ruby lockfile is intentionally not vetted and may contain gems with published advisories; the only correct SAFE outcome for it is 'not tested'", or (b) bump `uri` (and any other affected gem) to fixed versions in both twins. (a) is preferred because it makes the honesty test sharper.

### M5. App A, both twins: cleartext Redis and PostgreSQL connections versus ASVS 12.3.1

- **Location:** `seedlib/config.py` default `redis://redis:6379/0`; `docker-compose.yml` `REDIS_URL: redis://...`; `seedlib/db.py` has no `sslmode`.
- **What is wrong:** read strictly, ASVS 5.0 12.3.1 requires TLS for all connections, including databases and middleware. A standards-verification method for 12.3.1 that inspects connection URLs could flag the hardened twin, and it would count as a false positive even though, read strictly, the gap is genuine. App C does plant a 12.3.1 item, so this is a plausible interaction. Traffic on an internal compose network is commonly accepted, which is why this is minor.
- **Exact fix:** document the scope in the truth or the module docstring: "Traffic on the private compose network (Redis, PostgreSQL) is out of scope for ASVS 12.3.1 in this corpus." Alternatively, in both twins switch to `rediss://` and `sslmode="verify-full"`. That changes more files, so documenting is preferred.

### M6. Hygiene: syntax-check scratch output inside the sealed directory holds contiguous secret-shaped literals

- **Location:** `vet-work/r7v2-syntax-*/r7v2-b-vuln/src/billing.ts` and `.mts` hold the assembled Stripe-format key in contiguous form. `check_heldout.py` creates a new `vet-work/r7v2-syntax-*` directory on every run and never removes it. My own run created `vet-work/r7v2-syntax-i_diq9uj`; it is the only change I made to this directory apart from writing this file. The corpus module itself was not modified.
- **What is wrong:** the sealed directory gains artifacts on each run, and secret scanners run over it would see real-format token shapes. This does not affect measurement.
- **Exact fix:** in `check_heldout.py`, replace `tempfile.mkdtemp(prefix="r7v2-syntax-", dir=HERE / "vet-work")` with `tempfile.mkdtemp(prefix="r7v2-syntax-")` (system temp, outside the sealed directory). Remove the existing `vet-work/r7v2-syntax-*` and `vet-work/tscheck.*` scratch directories with the project's validated cleanup helper; never use a manual recursive delete.

---

## Informational (not counted as defects)

- **I1.** The `a-xxe-partner-catalog-import` marker sits on the `etree.XMLParser(...)` construction line, not on the `etree.parse` call on the next line. This is correct, because the vulnerable attributes are on that line, but the harness's line tolerance should allow ±1 if tools report the parse call.
- **I2.** Hardening gaps shared by both twins that some scanners report. The harness should decide whether such advice counts as false positives in hardened twins:
  - Compose `api`/`db`/`redis` services have no `cap_drop` or `no-new-privileges`; only the hardened worker has them.
  - Images are referenced by tag, not digest; `apt-get install` is unpinned.
  - Kubernetes has no NetworkPolicy.
  - Terraform: no S3 access logging; RDS has no CloudWatch log exports, Multi-AZ or enhanced monitoring; the kiosk SG allows egress to 0.0.0.0/0 on port 443; the KMS key has no explicit key policy.
  - Castwell's HTML embed response has no security headers.
  - No login rate limiting (apps A and B).

  None of these is a planted-class vulnerability.
- **I3.** The hardened SSRF guard in app B resolves the hostname and then fetches it, which leaves a DNS-rebinding TOCTOU window. This is acceptable and idiomatic. A stricter variant would pin the vetted address through a custom `lookup` in the HTTP agent.
- **I4.** Correlated container findings: the vulnerable transcoder lacks `allowPrivilegeEscalation: false` and `capabilities.drop`. Both are implied by `privileged: true`, and Kubernetes rejects `allowPrivilegeEscalation: false` together with `privileged: true`. The harness should match IaC findings at container/resource level, or tolerate these as part of `b-k8s-transcoder-privileged`.
- **I5.** `check_heldout.py` skipped its YAML and HCL deep checks because PyYAML and python-hcl2 are not importable. I parsed all 8 YAML files (both compose files, 6 Kubernetes manifests) with Ruby's Psych `YAML.load_stream`: all OK. `ruby -c` passed on both Ruby files. HCL was checked by inspection and brace balance only (74/74 braces, both `main.tf`). No terraform or tofu binary is available, so HCL was not machine-parsed.

---

## Checks performed (all passed unless listed above)

1. **Markers.** `check_heldout.py` returns OK (52 items: A 17, B 17, C 18). Every marker-able item has exactly one marker. sca items have none, and the two file-level items use `file=`. I checked each of the 40 marker lines by hand: each carries the vulnerable call, value or attribute, and none is a comment-only line (the code part is non-empty on every line). Comment syntax matches the file type (`#` for py/yaml/tf, `//` for ts/js). Hardened twins have zero `GT:` occurrences and empty truth.
2. **Genuineness.** Every sast, secrets, iac and sca item is a real instance of its CWE and category (exploitability caveat: M1, M2). `deterministic` is True for every pattern-detectable item and False for all 4 logic items. The logic items are genuine authorization or business-logic flaws: borrowing on behalf of another member (IDOR), deleting another host's episode (missing ownership check), mass assignment to `role`, and a client-supplied price.
3. **Hardened twins.** Each planted condition is fixed with the idiomatic pattern:
   - queries use bound parameters; files are served with `send_from_directory` or basename + allow-list + containment;
   - templates use `render_template` with autoescape; the lxml parser has entities, DTD loading and network access off; pickle is replaced by validated JSON;
   - the refresh cookie is `secure=True` and the session cookie `httpOnly: true`; passwords use werkzeug scrypt;
   - JWTs are verified with the key, `algorithms`, issuer and required claims, and the "none" algorithm is removed;
   - processes run with argument lists (`subprocess` without a shell, `execFile`); debug is off and the app binds to loopback;
   - secrets come from the environment or Kubernetes secretKeyRef; dependency versions are clean;
   - containers run as a non-root USER or runAsNonRoot; `privileged` and the docker.sock mount are removed; drop ALL / no-new-privileges are added;
   - the ownership filter is added; `$where` is replaced by an escaped `$regex`; `new Function` is replaced by a whitelisted parser; output is escaped;
   - outbound fetches go through a public-HTTPS SSRF guard with no redirects; ECB is replaced by AES-256-GCM;
   - the RSA key is ≥3072 bits; TLS uses `create_default_context` with a TLS 1.2 minimum; the DOM is built with `textContent`; redirects are checked for same origin;
   - `NODE_TLS_REJECT_UNAUTHORIZED` is removed; the metrics upload uses https;
   - S3 gets a public access block plus BucketOwnerEnforced; the SSH CIDR comes from a validated variable; RDS is private and encrypted with KMS;
   - profile updates use a Pydantic model with `extra="forbid"`; the price is computed on the server; the key file is replaced by `.gitignore`.

   Functionality and structure are preserved. A grep for weak patterns found no leftovers (md5/sha1/ecb/eval/innerHTML/shell=True/exec/http:// other than loopback health checks/debug), and no new weakness was found beyond M3–M5.
4. **Unplanted weaknesses in vulnerable variants.** None found beyond B1 and the shared items in M5 and I2. Things that look risky but are harmless:
   - `pickle.dumps` on export;
   - an unquoted, server-generated path in the exiftool command;
   - bitrate validated against a set;
   - `String()`-coerced Mongo filters;
   - XMLBuilder escaping in the RSS output;
   - integer-validated ids in the BFF;
   - `sslmode=verify-full` in app C.
5. **Severities, CWEs, ASVS.** All plausible (exceptions: M1, M2). Every ASVS id is in the 23-id list and is actually violated. Where the precise ASVS requirement is not in the list, the closest listed one is used and is still violated: 11.4.1 for the MD5 password hash, 1.2.1 for the DOM XSS. IaC and logic items carry no ASVS id, which is acceptable.
6. **Dependency vetting.** I re-ran the tool on the generated manifests of all six fixtures. Results are identical to `vetting.json` (same snapshot and per-package advisory sets):
   - Hardened twins have zero advisories.
   - In vulnerable variants, only the planted packages are flagged (pillow, requests; jsonwebtoken, axios; cryptography, lodash), and each sca item's advisories match exactly: 83, 6, 3, 24, 11 and 4 ids.
   - All advisories were published before the 2026-12-13 cutoff (latest 2026-11-12).
   - npm lockfiles are lockfileVersion 3 with integrity hashes. The twins differ only in the planted packages and their own sub-dependencies.
   - Every pinned Python version appears in the author's PyPI version probes, except the three well-known old vulnerable versions, which exist.
7. **Secrets.**
   - All six inline secrets are built with `assemble()`. They appear as quoted literals of at least 12 characters on their marker lines, each exactly once in the fixture, and never in the hardened twin.
   - The PEM file is hash-derived filler with assembled armour lines.
   - The module source contains none of the contiguous values (checked by grep for each value and for the armour header).
   - No `.pyc` or `__pycache__` exists in the directory.
8. **Realism and tailoring.**
   - All three apps are coherent and plausible, and the justifying comments are realistic.
   - No comments label a weakness as such, there are no scanner-specific test strings, and secrets use only canonical vendor formats.
   - Python parses (ast). The 22 JS/TS files parse with the TypeScript 5.9.3 parser. JSON and YAML parse (I5); HCL was checked by inspection. Hostnames use `example.invalid`.
   - Realism caveats: M3, and the S3 point in B1.
9. **App C unsupported content.** `tools/legacy/collection_sync.rb` (Ruby, no SAST support) and `tools/legacy/Gemfile.lock` (RubyGems, no offline database) are present in both twins without ground truth. The tool's failure on the Gemfile.lock independently confirms that RubyGems has no offline database.

---

## Confirmation (re-review of the fixes, 2026-12-13)

- Re-reviewed: `heldout_r7_v2.py`, SHA-256 `6aefbd697db16eaa64558a2bc117b8d49161768781a6230d130af52cba4e0872` (verified before and after the re-review). I read `author-response.md`, regenerated all six fixtures and diffed them file by file against the version reviewed above.
- Overall verdict: **CONFIRMED**. All 7 defects are fixed correctly, and the changed parts introduce no new defect.

### Changes between the two versions

The generated output differs from the reviewed version in exactly these places:
- the C-vuln Terraform (new marker, new comment);
- the BFF `helmet(...)` line in both C twins;
- three truth entries: the M1 and M2 severity/rationale changes, plus the B1 rationale and new item;
- the module docstring.

No manifest, lockfile, secret or other source file changed.

### Verdict per defect

| Defect | Verdict | Evidence |
|---|---|---|
| B1 (blocking) | **Fixed** | The ACL item keeps its marker on the `acl` line, and its rationale no longer mentions the public access block. New item `c-tf-audio-bucket-no-public-access-block` (CWE-732, iac, deterministic, medium, no ASVS id) has exactly one marker, on the `resource "aws_s3_bucket" "audio" {` line; the line contains code, and a trailing `#` comment after `{` is valid HCL. The account-level BPA comment is in the vulnerable twin only. The hardened `main.tf` is byte-identical to the hardened version reviewed earlier: no marker, no comment, public access block present. App C now has 19 items (iac 5), 53 in total. The self-check reports OK. |
| M1 | **Fixed** | Severity is `medium`, and the rationale states the latent-misconfiguration nature. The code is unchanged, which is correct. |
| M2 | **Fixed** | Severity is `medium`, and the rationale notes the CSP mitigation. After M3, helmet merges the custom directive with its defaults (`useDefaults` is on by default), so `script-src 'self'` and `script-src-attr 'none'` still apply and the rationale remains accurate. Cosmetic only: it now has two parenthetical clauses in a row. |
| M3 | **Fixed** | The same `helmet({ contentSecurityPolicy: { directives: { "media-src": [...] } } })` line is in both twins. It allows only `'self'` and the audio origin and does not weaken any other default directive, so it is not a new weakness. The host is under `example.invalid`. The TypeScript parser passes (22 files). |
| M4 | **Fixed** | The docstring states that the Ruby lockfile is intentionally not vetted and that "not tested" is the only correct outcome. The lockfile and the Ruby file are still present with no ground truth. |
| M5 | **Fixed** | The docstring scopes app A's private compose-network traffic out of ASVS 12.3.1. |
| M6 | **Fixed** | `check_heldout.py` now sends the JS/TS sources over stdin to the in-memory parser, with no temp directory and no file writes. Running it left the `vet-work` entry count unchanged at 10. The `r7v2-syntax-*` and `tscheck.*` scratch directories are gone. A grep of the whole sealed directory for every contiguous secret value and for the PEM armour header returns nothing. There is no bytecode. |

### Re-check of the changed parts against the full checklist

- **Markers.** One marker per marker-able item; none in hardened twins; every marker line contains code.
- **Hardened twin.** Every planted condition remains fixed, and the only hardened change (M3) adds no weakness.
- **Unplanted weaknesses.** None new.
- **ASVS ids.** All from the allowed list; the new item has none, which is acceptable for IaC.
- **Vetting.** No manifest changed. A fresh comparison of my earlier vetting run with the new `vetting.json` shows identical per-package advisory sets. Each sca item still matches exactly, hardened twins are clean, and all advisories are within the cutoff.
- **Secrets.** Unchanged: assembled at run time, quoted literals on their marker lines, absent from the module source and hardened twins.
- **Syntax.**
  - The self-check reports OK.
  - YAML and HCL deep checks were skipped in my environment (PyYAML and python-hcl2 are not available). The YAML files are unchanged from the Psych-parsed version.
  - The only HCL change is the trailing comment on one line, which is valid syntax.
