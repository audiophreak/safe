"""JSON Schema (draft 2020-12) of the canonical report document ``safe-report/1``.

Exports are validated against it before anything is written (and SARIF against the official SARIF 2.1.0
schema when SAFE's toolchain provides it). Extra keys are allowed at the top level of nested sections so the
schema stays a contract for what consumers rely on, while finding objects are fully specified.
"""

from __future__ import annotations

from typing import Any

SEVERITY = {"enum": ["critical", "high", "medium", "low", "info"]}
CLASS = {
    "enum": ["runtime_confirmed", "source_confirmed", "source_supported", "model_corroborated", "suspected", "refuted"]
}
CATEGORY = {
    "enum": [
        "confirmed_vulnerability",
        "confirmed_control_observation",
        "suspected_vulnerability",
        "informational",
        "refuted",
    ]
}
DECISION = {"enum": ["NOT_ASSESSED", "NO-GO", "INSUFFICIENT EVIDENCE", "CONDITIONAL GO", "GO"]}
STR_OR_NULL = {"type": ["string", "null"]}
SHA256 = {"type": "string", "pattern": "^[0-9a-f]{64}$"}

FINDING: dict[str, Any] = {
    "type": "object",
    "required": [
        "ref",
        "source",
        "id",
        "title",
        "severity",
        "confirmation_class",
        "category",
        "raw_status",
        "awaiting_validation",
        "disposition",
        "disposition_history",
        "location",
        "cwe",
        "cve",
        "evidence_ids",
        "simulated",
        "production_applicability",
    ],
    "properties": {
        "ref": {"type": "string", "pattern": "^(static|ai|runtime):[A-Za-z0-9._:-]{1,200}$"},
        "source": {"enum": ["static", "ai", "runtime"]},
        "title": {"type": "string"},
        "severity": SEVERITY,
        "confirmation_class": CLASS,
        "category": CATEGORY,
        "disposition": {"enum": ["open", "false_positive", "fix_claimed", "reopened"]},
        "awaiting_validation": {"type": "boolean"},
        "simulated": {"type": "boolean"},
        "cwe": {"type": "array", "items": {"type": "string"}},
        "cve": {"type": "array", "items": {"type": "string"}},
        "evidence_ids": {"type": "array", "items": {"type": "string"}},
        "location": STR_OR_NULL,
        "production_applicability": STR_OR_NULL,
        "validation_state": STR_OR_NULL,
        "contextual_severity": SEVERITY,
        "contextual_basis": STR_OR_NULL,
    },
}

REPORT_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://github.com/audiophreak/safe/schemas/safe-report-1.schema.json",
    "title": "SAFE assessment report (safe-report/1)",
    "type": "object",
    "required": [
        "format",
        "profile",
        "generated_at",
        "generator",
        "assessment",
        "executive_summary",
        "scope",
        "methodology",
        "tools",
        "models",
        "standards",
        "authorization",
        "findings",
        "findings_summary",
        "verification_coverage",
        "controls",
        "production_applicability",
        "remediation",
        "risk_acceptances",
        "residual_risks",
        "release",
        "limitations",
        "reproducibility",
        "audit",
        "integrity",
    ],
    "properties": {
        "format": {"const": "safe-report/1"},
        "profile": {"enum": ["private", "shareable"]},
        "assessment": {
            "type": "object",
            "required": ["id", "mode", "simulated", "state"],
            "properties": {
                "id": {"type": "string", "pattern": "^asm_[A-Za-z0-9]{6,64}$"},
                "simulated": {"type": "boolean"},
            },
        },
        "executive_summary": {
            "type": "object",
            "required": ["release_decision", "headline", "findings_by_class", "statement"],
            "properties": {"release_decision": DECISION},
        },
        "findings": {"type": "array", "items": FINDING},
        "release": {
            "type": "object",
            "required": ["gate", "policy", "recorded_decisions"],
            "properties": {
                "gate": {
                    "type": "object",
                    "required": [
                        "decision",
                        "policy_id",
                        "policy_version",
                        "policy_sha256",
                        "inputs_sha256",
                        "reasons",
                    ],
                    "properties": {"decision": DECISION, "policy_sha256": SHA256, "inputs_sha256": SHA256},
                }
            },
        },
        "limitations": {"type": "array", "items": {"type": "string"}, "minItems": 1},
        "audit": {
            "type": "object",
            "required": ["chain_head_sha256", "chain_entries", "chain_ok"],
            "properties": {"chain_head_sha256": SHA256},
        },
        "integrity": {"type": "object", "required": ["content_sha256"], "properties": {"content_sha256": SHA256}},
    },
}
