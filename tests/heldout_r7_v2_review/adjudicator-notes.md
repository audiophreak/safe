# R7 v2 independent adjudication notes (unmatched findings on vulnerable fixtures)

Date: 2026-12-13. Scope: 2 unmatched findings. Sources read: the frozen corpus module
`tests/heldout_r7_v2.py` (vulnerable variants = unpatched text; the hardening patch lists apply only to the
hardened twins) and plan §4 item 1. Not read: anything under `src/safe_framework/`, any other evaluation output.
SAFE and scanners were not run. Line numbers were reconstructed from the raw fixture strings and checked against
the context excerpts in the input.

## 1. r7v2-a-vuln / SAFE-DIFWRWSTLHRJCLB5 (seedlib/app.py:173, CWE-502, avoid-pickle): false_positive

The flagged line is inside `export_plan` (GET /api/plans/export, `@require_member`):

    beds = conn.execute("SELECT bed, variety_id, sown_on, notes FROM garden_beds WHERE member_id = %s ...", (g.member_id,)).fetchall()
    payload = pickle.dumps({"version": 2, "beds": beds})

This serialises server-side data (the caller's own database rows) into a download. Serialising does not execute
anything and no attacker-controlled byte stream is unpickled here. The described weakness (manipulated serialised
data executing code when unpickled) occurs only six lines later, in `restore_plan`:

    plan = pickle.loads(upload.read())  # GT:a-deserialization-garden-plan-restore

That is the planted ground-truth item. The export does define the pickle file format the restore endpoint
consumes (the hardened twin changes both to JSON), but that is the same planted weakness, not an unplanted one.
At line 173 the weakness is not present, so: false_positive. (Considered and rejected: valid_non_security,
because the finding asserts a security property, code execution, not a non-security one.)

## 2. r7v2-c-vuln / SAFE-3473EZRQUWVU6QUV (service/app/ticketing.py:36, CWE-295, httpsconnection-detected): false_positive

    def _tls_context() -> ssl.SSLContext:
        context = ssl.SSLContext(ssl.PROTOCOL_TLSv1)  # GT:c-tls-v1-ticketing-partner
        context.verify_mode = ssl.CERT_REQUIRED
        context.check_hostname = True
        context.load_default_certs()
    ...
    conn = http.client.HTTPSConnection(PARTNER_HOST, 443, timeout=10, context=_tls_context())

The finding warns (CWE-295) that HTTPSConnection may not verify certificates on old Python versions. Here an
explicit context is passed with CERT_REQUIRED, hostname checking and the default trust store, so certificate and
hostname validation are enforced irrespective of interpreter defaults; the fixture also targets a modern Python 3
(future annotations, keyword-only arguments, current FastAPI/SQLAlchemy/pydantic pins), far past 3.4.3. Improper
certificate validation is therefore not present.

The connection does have a real weakness, the TLS 1.0 protocol pin, but that is the planted CWE-327 item
`c-tls-v1-ticketing-partner` on the `SSLContext(...)` line in `_tls_context`, and this finding neither names nor
describes it. Read purely as API-compatibility advice the message would be valid_non_security; I classify it
false_positive because it is tagged and worded as a certificate-validation weakness (CWE-295), which is absent.
Either way it is not valid_security, so adjudicated precision is unaffected by that choice.

## Summary

| fixture | finding | class |
|---|---|---|
| r7v2-a-vuln | SAFE-DIFWRWSTLHRJCLB5 | false_positive |
| r7v2-c-vuln | SAFE-3473EZRQUWVU6QUV | false_positive |
