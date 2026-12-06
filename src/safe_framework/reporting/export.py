"""Report export and integrity verification (M7; AC-M7-03/04/05/09).

Exports are written **locally only**, below the assessment's private evidence directory
(``<evidence>/asm_<id>/reports/<UTC>-<profile>-<id>/``, directories 0700, files 0600, fd-relative contained
writes that refuse symlinks), or into an owner-chosen empty directory from the CLI. Each export has a
``manifest.json`` with the SHA-256 of every file, the report's content hash and the governance audit-chain
head; the export is recorded in the database and in the audit chain. SAFE never uploads a report.

:func:`verify_assessment` (``safe verify``) re-hashes every evidence file, every recorded export and the whole
governance audit chain, and reports any mismatch (AC-M7-05).
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from pathlib import Path
from typing import Any

import jsonschema

from safe_framework.engine.controller import Engine
from safe_framework.errors import NotFound, SafeError, ValidationFailed
from safe_framework.fsutil import ensure_private_dir, read_contained, validate_relpath, write_contained
from safe_framework.governance import store as gov
from safe_framework.reporting.build import Profile, build_report
from safe_framework.reporting.render import EXTENSIONS, FORMATS, render
from safe_framework.reporting.schema import REPORT_SCHEMA
from safe_framework.scanners.interop import validate_sarif
from safe_framework.store.db import write_tx
from safe_framework.store.repo import new_id
from safe_framework.timeutil import now_iso


def export_reports(
    engine: Engine,
    assessment_id: str,
    actor: object,
    *,
    formats: tuple[str, ...] = FORMATS,
    profile: Profile = "private",
    out_dir: Path | None = None,
    extra_redactions: tuple[str, ...] = (),
) -> dict[str, Any]:
    owner = gov.require_owner(actor)
    unknown = [f for f in formats if f not in FORMATS]
    if unknown or not formats:
        raise ValidationFailed(f"formats must be chosen from {', '.join(FORMATS)}")
    doc = build_report(engine, assessment_id, profile=profile, extra_redactions=extra_redactions)
    errors = sorted(jsonschema.Draft202012Validator(REPORT_SCHEMA).iter_errors(doc), key=lambda e: list(e.path))
    if errors:
        raise ValidationFailed(f"report does not match safe-report/1: {errors[0].message[:200]}")
    sarif_status = "not produced"
    if "sarif" in formats:
        try:
            problems = validate_sarif(engine.layout, json.loads(render(doc, "sarif")))
        except NotFound:
            sarif_status = "not performed: the official SARIF 2.1.0 schema is not installed (safe tools install)"
        else:
            if problems:
                raise ValidationFailed(f"SARIF output does not validate against SARIF 2.1.0: {problems[:3]}")
            sarif_status = "valid (official SARIF 2.1.0 schema)"
    stamp = now_iso().replace(":", "").replace("-", "")
    eid = new_id("rpt")
    if out_dir is None:
        root = engine.layout.assessment_dir(assessment_id)
        ensure_private_dir(root / "reports")
        rel_dir = f"reports/{stamp}-{profile}-{eid[4:]}"
    else:
        out_dir = out_dir.expanduser()
        if out_dir.exists() and (out_dir.is_symlink() or not out_dir.is_dir() or any(out_dir.iterdir())):
            raise ValidationFailed("the output directory must be a new or empty directory (never a symlink)")
        out_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(out_dir, 0o700)
        root, rel_dir = out_dir, ""
    files: dict[str, str] = {}
    for fmt in formats:
        data = render(doc, fmt).encode("utf-8")
        name = EXTENSIONS[fmt]
        write_contained(root, f"{rel_dir}/{name}" if rel_dir else name, data)
        files[name] = hashlib.sha256(data).hexdigest()
    conn = engine.conn()
    try:
        head = gov.verify_audit(conn)["head_sha256"]
        manifest = {
            "format": "safe-report-export/1",
            "export_id": eid,
            "assessment_id": assessment_id,
            "profile": profile,
            "created_at": now_iso(),
            "files": files,
            "report_content_sha256": doc["integrity"]["content_sha256"],
            "release_decision": doc["executive_summary"]["release_decision"],
            "audit_chain_head_before_export": head,
            "report_schema_validation": "valid (safe-report/1)",
            "sarif_schema_validation": sarif_status,
            "notice": "Local export. SAFE never uploads reports. Private profile: do not share.",
        }
        mjson = json.dumps(manifest, indent=1, sort_keys=True) + "\n"
        msha = hashlib.sha256(mjson.encode()).hexdigest()
        write_contained(root, f"{rel_dir}/manifest.json" if rel_dir else "manifest.json", mjson.encode())
        location = rel_dir if out_dir is None else str(out_dir)
        with write_tx(conn):
            seq = gov.append_audit(
                conn,
                owner,
                "report.export",
                eid,
                {"profile": profile, "formats": list(formats), "manifest_sha256": msha, "files": files},
                assessment_id=assessment_id,
            )
            conn.execute(
                "INSERT INTO report_exports (id, assessment_id, profile, relpath, manifest_json, manifest_sha256,"
                " audit_seq, created_at) VALUES (?,?,?,?,?,?,?,?)",
                (eid, assessment_id, profile, location, mjson, msha, seq, now_iso()),
            )
    finally:
        conn.close()
    path = root / rel_dir if rel_dir else root
    return {"export_id": eid, "directory": str(path), "files": files, "manifest_sha256": msha, "profile": profile}


def _hash_contained(root: Path, rel: str, size_hint: int) -> str:
    data = read_contained(root, rel, max_bytes=max(size_hint, 0) + 1)
    return hashlib.sha256(data).hexdigest()


def verify_assessment(engine: Engine, assessment_id: str) -> dict[str, Any]:
    """Evidence files, recorded exports and the governance audit chain; any mismatch is reported."""
    problems: list[str] = []
    checked = {"evidence": 0, "exports": 0}
    conn = engine.conn()
    try:
        gov._assessment(conn, assessment_id)
        purged = conn.execute(
            "SELECT quarantine_path, purged_at FROM purged_assessments WHERE assessment_id=?", (assessment_id,)
        ).fetchone()
        if purged is not None:  # M11 C6: controlled deletion is reported, never mistaken for tampering or success
            problems.append(
                f"assessment purged by the owner at {purged['purged_at']}; its evidence is in the quarantine "
                "and is not verified here"
            )
        root = engine.layout.assessment_dir(assessment_id)
        for e in conn.execute(
            "SELECT id, relpath, sha256, size_bytes FROM evidence WHERE assessment_id=? ORDER BY id", (assessment_id,)
        ):
            checked["evidence"] += 1
            try:
                validate_relpath(e["relpath"])
                digest = _hash_contained(root, e["relpath"], int(e["size_bytes"]))
            except (OSError, ValueError, SafeError) as exc:
                problems.append(f"evidence {e['id']}: unreadable or not contained ({exc.__class__.__name__})")
                continue
            if digest != e["sha256"]:
                problems.append(f"evidence {e['id']}: content changed (sha256 mismatch)")
        for x in conn.execute(
            "SELECT id, relpath, manifest_json, manifest_sha256 FROM report_exports WHERE assessment_id=? ORDER BY id",
            (assessment_id,),
        ):
            checked["exports"] += 1
            if hashlib.sha256(x["manifest_json"].encode()).hexdigest() != x["manifest_sha256"]:
                problems.append(f"export {x['id']}: recorded manifest altered")
                continue
            manifest = json.loads(x["manifest_json"])
            base, rel = (Path(x["relpath"]), "") if os.path.isabs(x["relpath"]) else (root, x["relpath"])
            for name, sha in sorted(manifest["files"].items()):
                try:
                    data = read_contained(base, f"{rel}/{name}" if rel else name, max_bytes=256 * 1024 * 1024)
                except (OSError, ValueError, SafeError):
                    problems.append(f"export {x['id']}: {name} missing or not contained")
                    continue
                if hashlib.sha256(data).hexdigest() != sha:
                    problems.append(f"export {x['id']}: {name} changed (sha256 mismatch)")
        chain = gov.verify_audit(conn)
        problems += [f"audit: {p}" for p in chain["problems"]]
    finally:
        conn.close()
    return {
        "assessment_id": assessment_id,
        "ok": not problems,
        "checked": checked,
        "audit_chain": {"entries": chain["entries"], "head_sha256": chain["head_sha256"], "ok": chain["ok"]},
        "problems": problems,
    }


def recorded_exports(conn: sqlite3.Connection, assessment_id: str) -> list[dict[str, Any]]:
    return [
        {
            "id": r["id"],
            "profile": r["profile"],
            "created_at": r["created_at"],
            "manifest_sha256": r["manifest_sha256"],
            "files": sorted(json.loads(r["manifest_json"])["files"]),
        }
        for r in conn.execute(
            "SELECT * FROM report_exports WHERE assessment_id=? ORDER BY created_at", (assessment_id,)
        )
    ]
