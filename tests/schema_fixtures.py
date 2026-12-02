"""Builders for *valid* synthetic schema fixtures (no real targets, hosts or people).

The positive fixture files in tests/fixtures/schemas/positive/ are rendered from these builders;
tests/test_m2_schemas.py checks that the files are current and that every one validates.
Regenerate with: ``uv run python -m tests.schema_fixtures``.
"""

from __future__ import annotations

import copy
import hashlib
from typing import Any

from safe_framework.schemas.approvals import BindingTuple, ProcedureSpec, ResourceLimits
from safe_framework.schemas.common import DataModification, EnvironmentClass, PolicyLevel
from safe_framework.schemas.targets import DifferenceDimension

T0 = "2026-12-02T10:00:00+00:00"
T1 = "2026-12-02T10:05:00+00:00"
T2 = "2026-12-02T10:10:00+00:00"
T_END = "2026-12-09T10:00:00+00:00"


def h(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def oci(label: str) -> str:
    return "sha256:" + h(label)


GIT = "a" * 40
OWNERSHIP = {"attested_by": "example owner", "attested_at": T0, "statement": "I own and may test this target."}


def identity(kind: str) -> dict[str, Any]:
    ids: dict[str, dict[str, Any]] = {
        "source_repository": {
            "kind": "source_repository",
            "st_dev": 1,
            "st_ino": 2,
            "commit": GIT,
            "tree": "b" * 40,
            "snapshot_manifest_sha256": h("snap"),
        },
        "git_revision": {"kind": "git_revision", "commit": GIT, "tag_object": "c" * 40, "signature_status": "verified"},
        "artifact": {
            "kind": "artifact",
            "files": [{"name": "ExampleApp.zip", "sha256": h("zip"), "size_bytes": 1024}],
            "file_type": "zip",
            "version": "1.2.0",
            "code_signature": {"team_id": "ABCDE12345", "cdhash": "d" * 40, "notarization": "stapled"},
        },
        "container_image": {"kind": "container_image", "manifest_digest": oci("img"), "platform": "linux/arm64"},
        "isolated_replica": {
            "kind": "isolated_replica",
            "image_digests": {"web": oci("img")},
            "deployment_manifest_sha256": h("deploy"),
            "runtime_config_fingerprint": h("cfg"),
            "synthetic_data_set_id": "seed-v1",
            "network_policy_id": "internal-only",
        },
        "staging_environment": {
            "kind": "staging_environment",
            "base_urls": ["https://staging.example.test"],
            "tls_certificate_sha256": h("cert"),
            "build_id_sha256": h("build"),
            "non_production_attestation": True,
        },
        "production_environment": {
            "kind": "production_environment",
            "base_urls": ["https://app.example.com"],
            "tls_certificate_sha256": h("pcert"),
            "build_id_sha256": h("pbuild"),
            "production_authorization_sha256": h("pauth"),
        },
        "macos_app_isolated": {
            "kind": "macos_app_isolated",
            "bundle_sha256": h("bundle"),
            "code_signature": {"ad_hoc": True, "hardened_runtime": True},
            "isolation_level": "I3",
            "vm_image_digest": h("vm"),
        },
    }
    return copy.deepcopy(ids[kind])


LOCATORS = {
    "source_repository": "~/Projects/example-app",
    "git_revision": "example-app@v1.2.0",
    "artifact": "ExampleApp.zip",
    "container_image": "registry.example.test/example-app:1.2.0",
    "isolated_replica": "replica:example-app",
    "staging_environment": "https://staging.example.test",
    "production_environment": "https://app.example.com",
    "macos_app_isolated": "ExampleApp.app",
}
VERIFY = {
    "source_repository": "local_git_objects",
    "git_revision": "local_git_objects",
    "artifact": "file_hash",
    "container_image": "registry_digest",
    "isolated_replica": "runtime_fingerprint",
    "staging_environment": "runtime_fingerprint",
    "production_environment": "runtime_fingerprint",
    "macos_app_isolated": "code_signature",
}


def target_identity(kind: str, tid: str | None = None) -> dict[str, Any]:
    return {
        "id": tid or f"tid_{kind.replace('_', '')[:20]}01",
        "display_name": f"Example {kind}",
        "locator": LOCATORS[kind],
        "identity": identity(kind),
        "ownership": OWNERSHIP,
        "data_classification": "internal",
        "recorded_at": T0,
        "verification_method": VERIFY[kind],
    }


def assessment_target_set() -> dict[str, Any]:
    src = target_identity("source_repository", "tid_src001")
    img = target_identity("container_image", "tid_img001")
    rep = target_identity("isolated_replica", "tid_rep001")
    return {
        "assessment_id": "asm_example01",
        "identities": [src, img, rep],
        "targets": [
            {"assessment_id": "asm_example01", "target_identity_id": "tid_src001", "role": "source"},
            {"assessment_id": "asm_example01", "target_identity_id": "tid_img001", "role": "build"},
            {"assessment_id": "asm_example01", "target_identity_id": "tid_rep001", "role": "runtime"},
        ],
    }


def lifecycle() -> dict[str, Any]:
    return {
        "state": "in_use",
        "inventory": [
            {
                "resource_kind": "network",
                "resource_id": "safe-net-1",
                "labels": {"safe.assessment": "asm_example01"},
                "recorded_at": T0,
                "created_at": T1,
            },
            {
                "resource_kind": "container",
                "resource_id": "safe-web-1",
                "labels": {"safe.assessment": "asm_example01"},
                "recorded_at": T0,
                "created_at": T1,
            },
        ],
        "baseline": {"snapshot_id": "baseline-1", "fingerprint_sha256": h("baseline"), "recorded_at": T1},
        "resets": [{"at": T2, "reason": "after_state_modification", "verified_fingerprint_sha256": h("baseline")}],
    }


def runtime_environment() -> dict[str, Any]:
    return {
        "id": "env_replica01",
        "target_identity_id": "tid_rep001",
        "environment_class": "isolated_replica",
        "disposable": True,
        "digest_pinned": True,
        "configuration_fingerprint": h("cfg"),
        "network_policy_id": "internal-only",
        "data_set_kind": "synthetic",
        "data_set_id": "seed-v1",
        "integrations": {"payments": "mocked", "email": "disabled"},
        "credentials_kind": "disposable",
        "lifecycle": lifecycle(),
    }


def environment_difference() -> dict[str, Any]:
    return {
        "id": "dif_payments01",
        "environment_id": "env_replica01",
        "dimension": "external_integrations",
        "reference_summary": "payments: live provider",
        "assessed_summary": "payments: recorded mock",
        "impact": "may_affect_findings",
        "affected_finding_classes": ["payment-flow"],
    }


def comparison() -> dict[str, Any]:
    dims = []
    for d in DifferenceDimension:
        if d is DifferenceDimension.EXTERNAL_INTEGRATIONS:
            dims.append(
                {
                    "dimension": d.value,
                    "reference_value_sha256": h("live"),
                    "reference_source": "operator_declaration",
                    "assessed_value_sha256": h("mock"),
                    "status": "different",
                    "impact": "may_affect_findings",
                    "affected_finding_classes": ["payment-flow"],
                    "limitation": "payments are mocked",
                }
            )
        elif d is DifferenceDimension.SCALE_RESOURCES:
            dims.append(
                {
                    "dimension": d.value,
                    "reference_value_sha256": None,
                    "reference_source": "unknown",
                    "assessed_value_sha256": h("small"),
                    "status": "unknown",
                    "impact": "may_affect_findings",
                    "affected_finding_classes": ["rate-limiting"],
                    "limitation": "production scale unknown",
                }
            )
        else:
            dims.append(
                {
                    "dimension": d.value,
                    "reference_value_sha256": h(d.value),
                    "reference_source": "deployment_manifest",
                    "assessed_value_sha256": h(d.value),
                    "status": "equal",
                    "impact": "none",
                }
            )
    return {
        "id": "cmp_replica01",
        "environment_id": "env_replica01",
        "reference_target_identity_id": "tid_prod001",
        "compared_at": T1,
        "dimensions": dims,
    }


def correlation() -> dict[str, Any]:
    return {
        "id": "cor_example01",
        "finding_id": "SAFE-ABCDEFGHIJKLMNOP",
        "links": [
            {"target_identity_id": "tid_src001", "evidence_ids": ["evd_src001"]},
            {"target_identity_id": "tid_rep001", "evidence_ids": ["evd_rep001"]},
        ],
        "basis": "digest_equal",
        "confidence": "HIGH",
        "created_at": T1,
    }


def testing_configuration() -> dict[str, Any]:
    return {
        "depth": "deep",
        "capabilities": ["sast", "dast_passive"],
        "policy": "P3",
        "effective_ceiling": "P2",
        "ceiling_source": "environment",
        "plan": [
            {
                "capability": "dast_passive",
                "target_identity_id": "tid_stg001",
                "permitted": True,
                "effective_policy": "P2",
                "reasons": ["not_implemented_in_this_build"],
                "operational_in_milestone": "M5",
                "runs_in_this_build": False,
            },
        ],
    }


def destination_policy() -> dict[str, Any]:
    return {
        "destinations": [
            {
                "target_name": "replica",
                "scheme": "http",
                "host": "127.0.0.1",
                "port": 8080,
                "methods": ["GET", "POST"],
                "allowed_addresses": ["127.0.0.1/32"],
            },
            {
                "target_name": "prod",
                "scheme": "https",
                "host": "app.example.com",
                "port": 443,
                "methods": ["GET", "HEAD"],
                "allowed_addresses": ["203.0.113.0/24"],
            },
        ]
    }


def manifest_v2() -> dict[str, Any]:
    return {
        "schema_version": 2,
        "scope": "Synthetic example: replica and production verification of example-app.",
        "authorized_by": "example owner",
        "authorized_at": T0,
        "valid_until": T_END,
        "targets": [
            {"name": "replica", "locator": "replica:example-app"},
            {"name": "prod", "locator": "https://app.example.com"},
        ],
        "environments": [
            {
                "id": "replica-env",
                "environment_class": "isolated_replica",
                "disposable": True,
                "digest_pinned": True,
                "synthetic_data": True,
                "policy_ceiling": "P5",
                "targets": ["replica"],
            },
            {"id": "prod-env", "environment_class": "production", "policy_ceiling": "P2", "targets": ["prod"]},
        ],
        "production_authorization": {
            "hosts": ["app.example.com"],
            "owner_attestation": True,
            "attestation_statement": "I am authorized to run passive checks against this production system.",
            "window_start": T1,
            "window_end": T2,
            "max_requests_per_second": 1.0,
            "allowed_checks": ["security-headers", "tls-configuration"],
            "policy_ceiling": "P2",
            "contact": "ops on-call (example)",
            "abort_procedure": "Stop SAFE with `safe stop`; notify the on-call contact.",
            "real_user_accounts_excluded": True,
        },
        "p5_rules": [
            {
                "id": "canary-injection",
                "environment_id": "replica-env",
                "technique_classes": ["injection_canary", "read_only_proof"],
                "targets": ["replica"],
                "max_actions": 20,
                "data_constraints": "synthetic seed data only",
                "window_start": T1,
                "window_end": T2,
                "stop_conditions": ["any 5xx burst", "canary not observed"],
            },
        ],
        "destinations": destination_policy(),
    }


PROCEDURE = {
    "adapter": "http-validator",
    "adapter_version": "0.0.0",
    "operation": "sqli-canary",
    "parameters": {"path": "/search", "param": "q"},
    "payload_class": "boolean-canary",
    "steps": ["send canary request", "compare responses"],
    "requires_clean_state": True,
}
LIMITS = {"max_requests": 10, "max_requests_per_second": 1.0, "max_duration_seconds": 60, "max_payload_bytes": 2048}


def approval_request(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "approval_id": "apr_example01",
        "assessment_id": "asm_example01",
        "run_epoch": 1,
        "finding_id": "SAFE-ABCDEFGHIJKLMNOP",
        "evidence_ids": ["evd_rep001"],
        "preliminary_severity": "HIGH",
        "confidence": "MEDIUM",
        "confidence_rationale": "scanner signal plus source path",
        "procedure": copy.deepcopy(PROCEDURE),
        "target": {
            "target_identity_id": "tid_rep001",
            "immutable_identity": oci("img"),
            "environment_class": "isolated_replica",
        },
        "required_permissions": {
            "capability": "exploit_validation",
            "policy_level": "P4",
            "identities_used": ["test-user-a"],
            "destinations": ["http://127.0.0.1:8080"],
        },
        "operation_risk_class": "R3_validate",
        "expected_effects": ["two read-only requests"],
        "potential_side_effects": ["error log entries"],
        "data_modification": "none",
        "resource_limits": copy.deepcopy(LIMITS),
        "max_executions": 1,
        "expires_at": T2,
        "manifest_sha256": h("manifest"),
        "policy": "P4",
        "proposer": {"kind": "adapter", "id": "http-validator", "version": "0.0.0"},
        "nonce": "f" * 32,
        "created_at": T0,
    }
    base.update(overrides)
    return finalize_request(base)


def finalize_request(req: dict[str, Any]) -> dict[str, Any]:
    """Recompute procedure and binding hashes (what an honest engine would record)."""
    req["procedure_sha256"] = ProcedureSpec.model_validate(req["procedure"]).sha256()
    binding = BindingTuple(
        procedure_sha256=req["procedure_sha256"],
        target_immutable_identity=req["target"]["immutable_identity"],
        environment_class=EnvironmentClass(req["target"]["environment_class"]),
        manifest_sha256=req["manifest_sha256"],
        policy=PolicyLevel(req["policy"]),
        limits=ResourceLimits.model_validate(req["resource_limits"]),
        data_modification=DataModification(req["data_modification"]),
        identities_used=tuple(req["required_permissions"]["identities_used"]),
        destinations=tuple(req["required_permissions"]["destinations"]),
    )
    req["binding_sha256"] = binding.sha256()
    return req


def approval_decision(decision: str = "approve", **overrides: Any) -> dict[str, Any]:
    base = {
        "approval_id": "apr_example01",
        "decision": decision,
        "channel": "console_session",
        "session_id_sha256": h("session"),
        "typed_confirmation": decision == "approve",
        "binding_sha256": approval_request()["binding_sha256"],
        "decided_at": T1,
    }
    base.update(overrides)
    return base


def operation_spec() -> dict[str, Any]:
    return {
        "name": "codesign-verify",
        "risk_class": "R0_inspect",
        "executes_target_code": False,
        "description": "verify the code signature of a copied app bundle",
    }


def finding_fields() -> dict[str, Any]:
    return {
        "finding_id": "SAFE-ABCDEFGHIJKLMNOP",
        "verification_status": "SUSPECTED",
        "validation_state": "AWAITING_APPROVAL",
        "target_identity_ids": ["tid_src001", "tid_rep001"],
        "runtime_evidence": True,
        "production_applicability": "uncertain",
        "environment_difference_ids": ["dif_payments01"],
    }


def execution_use() -> dict[str, Any]:
    return {
        "approval_id": "apr_example01",
        "nonce": "f" * 32,
        "assessment_id": "asm_example01",
        "run_epoch": 1,
        "binding_sha256": approval_request()["binding_sha256"],
        "started_at": T1,
    }


def positives() -> dict[str, list[tuple[str, dict[str, Any]]]]:
    kinds = list(LOCATORS)
    return {
        "target-identity": [(k, target_identity(k)) for k in kinds],
        "assessment-target-set": [("source-build-runtime", assessment_target_set())],
        "runtime-environment": [("replica", runtime_environment())],
        "environment-lifecycle": [("in-use", lifecycle())],
        "environment-difference": [("mocked-payments", environment_difference())],
        "replica-production-comparison": [("replica-vs-prod", comparison())],
        "correlation": [("digest-equal", correlation())],
        "testing-configuration": [("deep-p3-capped", testing_configuration())],
        "operation-spec": [("codesign-inspection", operation_spec())],
        "destination-policy": [("replica-and-prod", destination_policy())],
        "authorization-manifest-v2": [("replica-p5-prod-p2", manifest_v2())],
        "approval-request": [("p4-replica", approval_request())],
        "approval-decision": [("approve", approval_decision()), ("revoke", approval_decision("revoke"))],
        "approval-execution-use": [("first-use", execution_use())],
        "finding-targeting-fields": [("awaiting-validation", finding_fields())],
    }


FIXTURE_DIR = __import__("pathlib").Path(__file__).parent / "fixtures" / "schemas" / "positive"


def render_fixture_files() -> dict[str, str]:
    import json

    return {
        f"{model}--{case}.json": json.dumps(data, indent=2, sort_keys=True) + "\n"
        for model, cases in positives().items()
        for case, data in cases
    }


if __name__ == "__main__":
    FIXTURE_DIR.mkdir(parents=True, exist_ok=True)
    for name, text in render_fixture_files().items():
        (FIXTURE_DIR / name).write_text(text)
