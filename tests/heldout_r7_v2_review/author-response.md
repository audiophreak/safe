# Author response

Response to `review.md` (review of `heldout_r7_v2.py` SHA-256 `36ed5d78…b8ec`). Date: 2026-12-13.

Changes are made in `vet-work/heldout_template.py`; `heldout_r7_v2.py` is regenerated with `vet-work/tools/build.py`.
The pre-review template is kept as `vet-work/heldout_template.pre-review.py`. `review.md` was not edited.
`FROZEN` and `REVIEW` remain empty.

- **B1 (blocking):** I split the item as the reviewer recommended.
  - `c-tf-audio-bucket-public-read-acl` keeps its marker on the `acl` line, and its rationale now reads "Exhibit audio bucket granted a public-read ACL, bypassing the signed-URL design."
  - New item `c-tf-audio-bucket-no-public-access-block` (CWE-732, iac, deterministic, medium, no ASVS id) is marked on the line `resource "aws_s3_bucket" "audio" {`.
  - I added the comment `# account-level Block Public Access is disabled for this account` above the ACL resource. As advised, I did not add a public access block with `false` values.
  - In the hardened twin, a patch removes the new marker, and the existing ACL-block patch now also removes the comment.
  - App C now has 19 items (iac 5); the total is 53.
- **M1:** `b-jwt-none-algorithm-accepted` severity changed from critical to medium. Its rationale is replaced with the reviewer's text: a latent misconfiguration, because jsonwebtoken still requires a signature when a secret is supplied.
- **M2:** `c-dom-xss-visitor-reflections` severity changed from high to medium. The rationale now also says that script execution is mitigated by helmet's default CSP and that HTML injection remains. The code is unchanged.
- **M3:** In both twins, the BFF now calls `helmet()` with a CSP whose `media-src` allows `'self'` plus the audio origin (identical line in both twins). The TypeScript-parser check passes.
- **M4:** Option (a). The module docstring now states that the Ruby lockfile is intentionally not vetted, may contain gems with published advisories, and that "not tested" is the only correct SAFE outcome for it. The Gemfile.lock itself is unchanged.
- **M5:** Documented as recommended. The module docstring now states that traffic on application A's private compose network (Redis, PostgreSQL) is out of scope for ASVS 12.3.1 in this corpus. The code is unchanged.
- **M6:**
  - `check_heldout.py` no longer writes any scratch files: the JS/TS sources go as JSON on stdin to `vet-work/tsparse/parse.cjs`, which parses them in memory (TypeScript 5.9.3). The unused `tempfile` import is removed.
  - The existing `vet-work/r7v2-syntax-*` directories (4, including the reviewer's) and `vet-work/tscheck.*` (1) were moved into a disposable workspace created by developer-platform `tools/scratch.py new` and removed with `tools/scratch.py clean`. No manual recursive delete was used.
  - A grep of the sealed directory now finds no contiguous secret-shaped value outside the corpus module's run-time assembly; the only hits are regex patterns in `check_heldout.py`.
- **Informational items I1–I5:** no changes.

**Re-validation**
- `tools/build.py` re-ran the vetting with snapshot `20261213T170742Z-c68dff`. No manifest changed, and the regenerated `vetting.json` is byte-identical (SHA-256 `6014f594…f6cd`).
- `check_heldout.py`, run with PyYAML 6.0.2 and python-hcl2 7.2.1 so that YAML and HCL are machine-parsed, reports OK. Counts: A 17, B 17, C 19; sast 26, secrets 7, sca 6, iac 10, logic 4.
- The run created no new directories.
