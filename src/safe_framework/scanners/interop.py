"""SARIF 2.1.0 and CycloneDX 1.7 interoperability (M3; AC-M3-06, SARIF import per the roadmap).

Schemas are the official OASIS (SARIF 2.1.0, errata 01) and CycloneDX 1.7 schemas installed by
``safe tools install`` (pinned data items); they are loaded locally and references are resolved
only within that set, never over the network. Imported SARIF is untrusted input: it is size-capped,
schema-validated and reduced to observations (it can never create confirmed findings or PASS).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from jsonschema import Draft7Validator, Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7, DRAFT202012

from safe_framework.errors import NotFound, ValidationFailed
from safe_framework.paths import Layout
from safe_framework.scanners.adapters import RawFinding
from safe_framework.scanners.toolchain import data_snapshot, load_manifest
from safe_framework.version import __version__

MAX_SARIF_BYTES = 64 * 1024 * 1024
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
LEVEL_TO_SEVERITY = {"error": "high", "warning": "medium", "note": "low", "none": "info"}
SEVERITY_TO_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def _schema_dir(layout: Layout, data_id: str) -> Path:
    snap = data_snapshot(layout, load_manifest().data_item(data_id))
    if snap is None:
        raise NotFound(f"{data_id} is not installed (`safe tools install {data_id}`)", code="schema_unavailable")
    return snap[0] / "content"


def sarif_validator(layout: Layout) -> Draft7Validator:
    schema = json.loads((_schema_dir(layout, "sarif-schema") / "sarif-schema-2.1.0.json").read_bytes())
    return Draft7Validator(schema)


def cyclonedx_validator(layout: Layout) -> Draft7Validator | Draft202012Validator:
    d = _schema_dir(layout, "cyclonedx-schema")
    bom = json.loads((d / "bom-1.7.schema.json").read_bytes())
    resources = []
    for name in ("spdx.schema.json", "jsf-0.82.schema.json"):
        doc = json.loads((d / name).read_bytes())
        spec = DRAFT202012 if "2020-12" in str(doc.get("$schema", "")) else DRAFT7
        res = Resource.from_contents(doc, default_specification=spec)
        resources.append((name, res))
        if "$id" in doc:
            resources.append((str(doc["$id"]), res))
    registry: Registry[Any] = Registry().with_resources(resources)
    cls = Draft202012Validator if "2020-12" in str(bom.get("$schema", "")) else Draft7Validator
    return cls(bom, registry=registry)


def validate_cyclonedx(layout: Layout, doc: dict[str, Any]) -> list[str]:
    v = cyclonedx_validator(layout)
    return [f"{'/'.join(map(str, e.absolute_path))}: {e.message[:200]}" for e in v.iter_errors(doc)][:50]


def to_sarif(document: dict[str, Any]) -> dict[str, Any]:
    """SARIF 2.1.0 log for a findings document (one run, driver "SAFE", rules = tool rules)."""
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for f in document["findings"]:
        rule_id = f"{f['detail'].get('tool')}/{f['detail'].get('rule')}"
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": f["title"][:200]},
                "properties": {"tags": [f["discipline"], f["kind"], *f["cwe"]]},
            }
        loc: dict[str, Any] = {"physicalLocation": {"artifactLocation": {"uri": f["path"] or "."}}}
        if f["start_line"]:
            loc["physicalLocation"]["region"] = {"startLine": f["start_line"]}
            if f["end_line"] and f["end_line"] >= f["start_line"]:
                loc["physicalLocation"]["region"]["endLine"] = f["end_line"]
        results.append(
            {
                "ruleId": rule_id,
                "level": SEVERITY_TO_LEVEL[f["severity"]],
                "message": {"text": f["title"]},
                "locations": [loc],
                "partialFingerprints": {"safeFingerprint/v1": f["fingerprint"]},
                "properties": {
                    "safeId": f["id"],
                    "kind": f["kind"],
                    "cwe": f["cwe"],
                    "cve": f["cve"],
                    "observations": len(f["observations"]),
                },
            }
        )
    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SAFE",
                        "version": __version__,
                        "informationUri": "https://github.com/audiophreak/safe",
                        "rules": [rules[k] for k in sorted(rules)],
                    }
                },
                "results": results,
                "properties": {
                    "assessmentId": document["assessment_id"],
                    "securityVerdict": "NOT_ASSESSED",
                    "snapshotSha256": document.get("snapshot_sha256"),
                },
            }
        ],
    }


def validate_sarif(layout: Layout, doc: dict[str, Any]) -> list[str]:
    v = sarif_validator(layout)
    return [f"{'/'.join(map(str, e.absolute_path))}: {e.message[:200]}" for e in v.iter_errors(doc)][:50]


def import_sarif(layout: Layout, data: bytes, *, source_name: str) -> list[RawFinding]:
    """Parse an external SARIF 2.1.0 log into scanner observations (validated, size-capped)."""
    if len(data) > MAX_SARIF_BYTES:
        raise ValidationFailed("SARIF file exceeds the size limit")
    try:
        doc = json.loads(data)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValidationFailed("SARIF file is not valid JSON") from exc
    errors = validate_sarif(layout, doc)
    if errors:
        raise ValidationFailed(f"SARIF file does not validate against SARIF 2.1.0: {errors[:3]}")
    out: list[RawFinding] = []
    for run in doc.get("runs") or []:
        tool = str(((run.get("tool") or {}).get("driver") or {}).get("name", "sarif"))[:60]
        for r in run.get("results") or []:
            locs = r.get("locations") or [{}]
            phys = (locs[0] or {}).get("physicalLocation") or {}
            uri = str((phys.get("artifactLocation") or {}).get("uri", ""))[:500] or None
            line = (phys.get("region") or {}).get("startLine")
            msg = str((r.get("message") or {}).get("text", ""))[:300]
            out.append(
                RawFinding(
                    tool=f"sarif:{tool}",
                    rule=str(r.get("ruleId", "unknown"))[:200],
                    discipline="sast",
                    kind="scanner_observation",
                    title=msg or str(r.get("ruleId", "SARIF result")),
                    severity=LEVEL_TO_SEVERITY.get(str(r.get("level", "warning")), "medium"),
                    path=uri,
                    start_line=int(line) if isinstance(line, int) and line > 0 else None,
                    detail={"imported_from": source_name},
                    raw={"ruleId": r.get("ruleId"), "level": r.get("level"), "uri": uri, "line": line},
                )
            )
    return out
