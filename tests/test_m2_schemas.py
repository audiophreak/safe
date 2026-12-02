"""M2 amendment schemas: positive fixtures, negative invariants and JSON Schema drift.

AC-M2-07 (schemas + positive/negative fixtures), AC-M2-08 (invariants), AC-M2-09 (2026-12-02
additions). All data is synthetic.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from safe_framework.schemas.export import ALL_MODELS, check_schemas, render_schemas
from tests import schema_fixtures as fx

REPO = Path(__file__).resolve().parent.parent


def test_positive_fixture_files_are_current_and_valid() -> None:
    rendered = fx.render_fixture_files()
    on_disk = {p.name: p.read_text() for p in fx.FIXTURE_DIR.glob("*.json")}
    assert on_disk == rendered, "regenerate with `uv run python -m tests.schema_fixtures`"
    for name, text in rendered.items():
        ALL_MODELS[name.split("--")[0]].model_validate(json.loads(text))


def test_all_eight_target_kinds_have_positive_fixtures() -> None:
    kinds = {json.loads(t)["identity"]["kind"] for n, t in fx.render_fixture_files().items() if n.startswith("target-")}
    assert kinds == set(fx.LOCATORS) and len(kinds) == 8


def test_committed_json_schemas_match_models() -> None:
    assert check_schemas(REPO / "schemas") == [], "run `uv run safe schemas export`"
    for text in render_schemas().values():
        schema = json.loads(text)
        assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
        assert schema.get("additionalProperties") is False or "$defs" in schema or "properties" in schema


def _set(d: Any, path: str, value: Any) -> None:
    keys = path.split(".")
    for k in keys[:-1]:
        d = d[int(k)] if isinstance(d, list) else d[k]
    last = keys[-1]
    if value is _DELETE:
        del d[last]
    elif isinstance(d, list):
        d[int(last)] = value
    else:
        d[last] = value


_DELETE = object()

Mut = list[tuple[str, Any]]
# (case id, model, builder, mutations, expected message fragment)
NEGATIVE: list[tuple[str, str, Callable[[], dict[str, Any]], Mut, str]] = [
    # --- mutable references used as identities (AC-M2-08) ---
    (
        "git-branch-as-commit",
        "target-identity",
        lambda: fx.target_identity("git_revision"),
        [("identity.commit", "main")],
        "mutable references",
    ),
    (
        "tag-as-commit",
        "target-identity",
        lambda: fx.target_identity("git_revision"),
        [("identity.commit", "v1.2.0")],
        "mutable references",
    ),
    (
        "image-tag-as-digest",
        "target-identity",
        lambda: fx.target_identity("container_image"),
        [("identity.manifest_digest", "example-app:latest")],
        "image tags are mutable",
    ),
    (
        "replica-image-tag",
        "target-identity",
        lambda: fx.target_identity("isolated_replica"),
        [("identity.image_digests", {"web": "example-app:1.2.0"})],
        "image tags are mutable",
    ),
    (
        "locator-digest-differs",
        "target-identity",
        lambda: fx.target_identity("container_image"),
        [("locator", "registry.example.test/example-app@" + fx.oci("other"))],
        "locator digest differs",
    ),
    (
        "declared-content-identity",
        "target-identity",
        lambda: fx.target_identity("artifact"),
        [("verification_method", "operator_declaration")],
        "verified from content",
    ),
    (
        "staging-without-attestation",
        "target-identity",
        lambda: fx.target_identity("staging_environment"),
        [("identity.non_production_attestation", False)],
        "non_production_attestation",
    ),
    (
        "production-without-authorization",
        "target-identity",
        lambda: fx.target_identity("production_environment"),
        [("identity.production_authorization_sha256", _DELETE)],
        "production_authorization_sha256",
    ),
    (
        "production-plain-http",
        "target-identity",
        lambda: fx.target_identity("production_environment"),
        [("identity.base_urls", ["http://app.example.com"])],
        "https",
    ),
    (
        "credentials-in-url",
        "target-identity",
        lambda: fx.target_identity("staging_environment"),
        [("identity.base_urls", ["https://user:pw@staging.example.test"])],
        "credentials",
    ),
    (
        "macos-i3-without-vm",
        "target-identity",
        lambda: fx.target_identity("macos_app_isolated"),
        [("identity.vm_image_digest", None)],
        "I3 requires",
    ),
    (
        "replica-with-production-data",
        "target-identity",
        lambda: fx.target_identity("isolated_replica"),
        [("data_classification", "production_data")],
        "never hold production data",
    ),
    (
        "unknown-field",
        "target-identity",
        lambda: fx.target_identity("artifact"),
        [("extra_permissions", True)],
        "Extra inputs",
    ),
    # --- roles ---
    (
        "role-kind-mismatch",
        "assessment-target-set",
        fx.assessment_target_set,
        [("targets.0.role", "runtime")],
        "not valid for target kind",
    ),
    (
        "unknown-target",
        "assessment-target-set",
        fx.assessment_target_set,
        [("targets.0.target_identity_id", "tid_missing01")],
        "unknown target identity",
    ),
    # --- runtime environments and lifecycle (TGT-05, ENV-01…05) ---
    (
        "replica-shared-creds",
        "runtime-environment",
        fx.runtime_environment,
        [("credentials_kind", "shared")],
        "disposable credentials",
    ),
    (
        "replica-live-integration",
        "runtime-environment",
        fx.runtime_environment,
        [("integrations", {"payments": "live"})],
        "live external",
    ),
    (
        "replica-masked-data",
        "runtime-environment",
        fx.runtime_environment,
        [("data_set_kind", "masked")],
        "synthetic data only",
    ),
    ("disposable-without-lifecycle", "runtime-environment", fx.runtime_environment, [("lifecycle", None)], "lifecycle"),
    (
        "macos-without-isolation",
        "runtime-environment",
        fx.runtime_environment,
        [("environment_class", "macos_native")],
        "isolation level",
    ),
    (
        "created-before-recorded",
        "environment-lifecycle",
        fx.lifecycle,
        [("inventory.0.created_at", "2026-12-02T09:00:00+00:00")],
        "recorded before the resource",
    ),
    (
        "in-use-without-baseline",
        "environment-lifecycle",
        fx.lifecycle,
        [("baseline", None), ("resets", [])],
        "baseline snapshot is required",
    ),
    (
        "unverified-reset",
        "environment-lifecycle",
        fx.lifecycle,
        [("resets.0.verified_fingerprint_sha256", fx.h("dirty"))],
        "unverified reset",
    ),
    ("cleaned-with-leftovers", "environment-lifecycle", fx.lifecycle, [("state", "cleaned")], "destroyed and verified"),
    (
        "cleanup-failed-without-ids",
        "environment-lifecycle",
        fx.lifecycle,
        [("state", "cleanup_failed")],
        "exact resource ids",
    ),
    # --- differences, comparison, correlation ---
    (
        "difference-without-classes",
        "environment-difference",
        fx.environment_difference,
        [("affected_finding_classes", [])],
        "affected finding classes",
    ),
    (
        "comparison-missing-dimension",
        "replica-production-comparison",
        lambda: {**fx.comparison(), "dimensions": fx.comparison()["dimensions"][:-1]},
        [],
        "every dimension",
    ),
    (
        "unknown-source-marked-equal",
        "replica-production-comparison",
        fx.comparison,
        [("dimensions.8.status", "equal"), ("dimensions.8.impact", "none")],
        "status 'unknown'",
    ),
    (
        "difference-without-limitation",
        "replica-production-comparison",
        fx.comparison,
        [("dimensions.5.limitation", "")],
        "limitation",
    ),
    (
        "correlation-single-target",
        "correlation",
        fx.correlation,
        [("links.1.target_identity_id", "tid_src001")],
        "two distinct targets",
    ),
    (
        "weak-correlation-high-confidence",
        "correlation",
        fx.correlation,
        [("basis", "declared"), ("assumption", "operator says tag v1 is deployed")],
        "HIGH confidence",
    ),
    # --- testing configuration ---
    (
        "ceiling-above-policy",
        "testing-configuration",
        fx.testing_configuration,
        [("effective_ceiling", "P4")],
        "never exceed",
    ),
    (
        "plan-for-unselected",
        "testing-configuration",
        fx.testing_configuration,
        [("capabilities", ["sast"])],
        "unselected capability",
    ),
    # --- risk-proportional isolation (ISO-02) ---
    (
        "executing-op-as-inspection",
        "operation-spec",
        fx.operation_spec,
        [("executes_target_code", True)],
        "never R0_inspect",
    ),
    # --- network destinations (NET) ---
    (
        "destination-whole-internet",
        "destination-policy",
        fx.destination_policy,
        [("destinations.0.allowed_addresses", ["0.0.0.0/0"])],
        "whole address space",
    ),
    (
        "auto-follow-redirects",
        "destination-policy",
        fx.destination_policy,
        [("redirects", "follow")],
        "reevaluate_never_follow",
    ),
    # --- manifest v2 invariants (AC-M2-08) ---
    (
        "production-ceiling-p3",
        "authorization-manifest-v2",
        fx.manifest_v2,
        [("environments.1.policy_ceiling", "P3")],
        "exceeds the v1 code ceiling",
    ),
    (
        "production-ceiling-p4",
        "authorization-manifest-v2",
        fx.manifest_v2,
        [("environments.1.policy_ceiling", "P4")],
        "exceeds the v1 code ceiling",
    ),
    (
        "production-authorization-p3",
        "authorization-manifest-v2",
        fx.manifest_v2,
        [("production_authorization.policy_ceiling", "P3")],
        "P1/P2 in v1",
    ),
    (
        "production-without-authorization",
        "authorization-manifest-v2",
        fx.manifest_v2,
        [("production_authorization", None)],
        "separate production_authorization",
    ),
    (
        "production-unsafe-method",
        "authorization-manifest-v2",
        fx.manifest_v2,
        [("destinations.destinations.1.methods", ["GET", "POST"])],
        "safe methods only",
    ),
    (
        "production-rate-above-1",
        "authorization-manifest-v2",
        fx.manifest_v2,
        [("production_authorization.max_requests_per_second", 5)],
        "less than or equal to 1",
    ),
    (
        "production-real-accounts",
        "authorization-manifest-v2",
        fx.manifest_v2,
        [("production_authorization.real_user_accounts_excluded", False)],
        "real_user_accounts_excluded",
    ),
    (
        "p5-rule-on-production",
        "authorization-manifest-v2",
        fx.manifest_v2,
        [("p5_rules.0.environment_id", "prod-env"), ("p5_rules.0.targets", ["prod"])],
        "P5 is only available",
    ),
    (
        "destructive-technique",
        "authorization-manifest-v2",
        fx.manifest_v2,
        [("p5_rules.0.technique_classes", ["denial_of_service"])],
        "destructive technique",
    ),
    (
        "p5-not-disposable",
        "authorization-manifest-v2",
        fx.manifest_v2,
        [("environments.0.disposable", False)],
        "exceeds the v1 code ceiling",
    ),
    (
        "p5-without-synthetic-data",
        "authorization-manifest-v2",
        fx.manifest_v2,
        [("environments.0.synthetic_data", False)],
        "exceeds the v1 code ceiling",
    ),
    (
        "staging-p5",
        "authorization-manifest-v2",
        fx.manifest_v2,
        [("environments.0.environment_class", "staging")],
        "exceeds the v1 code ceiling",
    ),
    (
        "macos-i1-p3",
        "authorization-manifest-v2",
        fx.manifest_v2,
        [
            ("environments.0.environment_class", "macos_native"),
            ("environments.0.isolation_level", "I1"),
            ("environments.0.policy_ceiling", "P3"),
            ("p5_rules", []),
        ],
        "exceeds the v1 code ceiling",
    ),
    (
        "macos-i2-exploit-validation",
        "authorization-manifest-v2",
        fx.manifest_v2,
        [
            ("environments.0.environment_class", "macos_native"),
            ("environments.0.isolation_level", "I2"),
            ("environments.0.policy_ceiling", "P4"),
            ("p5_rules", []),
        ],
        "exceeds the v1 code ceiling",
    ),
    (
        "approval-expiry-too-long",
        "authorization-manifest-v2",
        fx.manifest_v2,
        [("approval_defaults", {"expiry_seconds": 172800})],
        "less than or equal to 86400",
    ),
    # --- approvals (AC-M2-08/09) ---
    (
        "approval-without-binding",
        "approval-request",
        fx.approval_request,
        [("binding_sha256", _DELETE)],
        "binding_sha256",
    ),
    ("approval-without-expiry", "approval-request", fx.approval_request, [("expires_at", _DELETE)], "expires_at"),
    ("approval-without-nonce", "approval-request", fx.approval_request, [("nonce", _DELETE)], "nonce"),
    (
        "approval-binding-forged",
        "approval-request",
        fx.approval_request,
        [("binding_sha256", fx.h("forged"))],
        "does not match the binding",
    ),
    (
        "approval-procedure-changed",
        "approval-request",
        fx.approval_request,
        [("procedure.parameters", {"path": "/admin"})],
        "procedure_sha256 does not match",
    ),
    (
        "approval-expires-in-2-days",
        "approval-request",
        lambda: fx.approval_request(expires_at="2026-12-04T10:00:00+00:00"),
        [],
        "within 24 hours",
    ),
    (
        "approval-on-production",
        "approval-request",
        lambda: fx.approval_request(
            target={
                "target_identity_id": "tid_prod001",
                "immutable_identity": fx.h("fp"),
                "environment_class": "production",
            }
        ),
        [],
        "production exploitation",
    ),
    (
        "approval-macos-i2",
        "approval-request",
        lambda: fx.approval_request(
            target={
                "target_identity_id": "tid_mac001",
                "immutable_identity": fx.h("b"),
                "environment_class": "macos_native",
                "isolation_level": "I2",
            }
        ),
        [],
        "disposable VM (I3)",
    ),
    (
        "approval-p5-staging",
        "approval-request",
        lambda: fx.approval_request(
            policy="P5",
            required_permissions={
                "capability": "exploit_validation",
                "policy_level": "P5",
                "identities_used": [],
                "destinations": [],
            },
            target={
                "target_identity_id": "tid_stg001",
                "immutable_identity": fx.h("s"),
                "environment_class": "staging",
            },
        ),
        [],
        "P5 is not available on staging",
    ),
    (
        "approval-for-p3",
        "approval-request",
        lambda: fx.approval_request(
            policy="P3",
            required_permissions={
                "capability": "dast_active",
                "policy_level": "P3",
                "identities_used": [],
                "destinations": [],
            },
        ),
        [],
        "approval requests are for P4",
    ),
    (
        "approval-staging-modifies-records",
        "approval-request",
        lambda: fx.approval_request(
            data_modification="modifies_records",
            target={
                "target_identity_id": "tid_stg001",
                "immutable_identity": fx.h("s"),
                "environment_class": "staging",
            },
        ),
        [],
        "test data",
    ),
    (
        "model-proposal-without-session",
        "approval-request",
        lambda: fx.approval_request(proposer={"kind": "model", "id": "model-x", "version": "1"}),
        [],
        "effective model",
    ),
    (
        "approve-without-confirmation",
        "approval-decision",
        fx.approval_decision,
        [("typed_confirmation", False)],
        "typed confirmation",
    ),
    (
        "decision-from-model-channel",
        "approval-decision",
        fx.approval_decision,
        [("channel", "model")],
        "console_session",
    ),
    # --- finding fields (EVD-07…09) ---
    (
        "runtime-finding-without-applicability",
        "finding-targeting-fields",
        fx.finding_fields,
        [("production_applicability", None)],
        "production applicability",
    ),
    (
        "reduced-applicability-without-differences",
        "finding-targeting-fields",
        fx.finding_fields,
        [("environment_difference_ids", [])],
        "cite the differences",
    ),
    (
        "validated-without-runtime-confirmation",
        "finding-targeting-fields",
        fx.finding_fields,
        [("validation_state", "VALIDATED")],
        "CONFIRMED_RUNTIME",
    ),
    (
        "runtime-confirmed-without-evidence",
        "finding-targeting-fields",
        fx.finding_fields,
        [("verification_status", "CONFIRMED_RUNTIME")],
        "runtime confirmation evidence",
    ),
]


@pytest.mark.parametrize(
    ("model", "build", "mutations", "fragment"), [c[1:] for c in NEGATIVE], ids=[c[0] for c in NEGATIVE]
)
def test_negative_fixture_rejected(
    model: str, build: Callable[[], dict[str, Any]], mutations: Mut, fragment: str
) -> None:
    data = copy.deepcopy(build()) if mutations else None
    if data is None:
        with pytest.raises(ValidationError) as exc:
            ALL_MODELS[model].model_validate(build())
    else:
        for path, value in mutations:
            _set(data, path, value)
        with pytest.raises(ValidationError) as exc:
            ALL_MODELS[model].model_validate(data)
    assert fragment.lower() in str(exc.value).lower()


def test_negative_cases_cover_every_exported_amendment_model() -> None:
    covered = {c[1] for c in NEGATIVE}
    amendment = {
        "target-identity",
        "assessment-target-set",
        "runtime-environment",
        "environment-lifecycle",
        "environment-difference",
        "replica-production-comparison",
        "correlation",
        "testing-configuration",
        "operation-spec",
        "destination-policy",
        "authorization-manifest-v2",
        "approval-request",
        "approval-decision",
        "finding-targeting-fields",
    }
    assert amendment <= covered


def test_v1_manifests_still_accepted() -> None:
    from safe_framework.policy.manifest import parse_manifest

    m = parse_manifest({"scope": "x", "authorized_by": "o", "authorized_at": fx.T0, "valid_until": fx.T_END})
    assert m.schema_version == 1
