"""Shared types for the M2 schemas (targets, policies, approvals; targets-and-testing-policies §6).

These are *data contracts*. Nothing in ``safe_framework.schemas`` performs runtime testing, opens a
network connection or executes an approval: the M2 deliverable is the schema and its invariants.
Operational enforcement arrives in M5 and reuses the pure decision functions defined here.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Any

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
GIT_SHA = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
OCI_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
ID_RE = r"^[a-z][a-z0-9]{1,15}_[A-Za-z0-9]{6,64}$"
NAME_RE = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"


class StrictModel(BaseModel):
    """Immutable, closed models: unknown keys are rejected (no silent widening of authority)."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=False)


def _sha256(v: str) -> str:
    if not SHA256_HEX.match(v):
        raise ValueError("must be a lowercase hex SHA-256 (64 characters)")
    return v


def _git_sha(v: str) -> str:
    if not GIT_SHA.match(v):
        raise ValueError(
            "must be a full commit object id (40 or 64 lowercase hex); branch and tag names are mutable "
            "references and are recorded as locators, never as identities"
        )
    return v


def _oci_digest(v: str) -> str:
    if not OCI_DIGEST.match(v):
        raise ValueError(
            "must be an OCI content digest 'sha256:<64 hex>'; image tags are mutable references and are "
            "recorded as locators, never as identities"
        )
    return v


def _aware(v: datetime) -> datetime:
    if v.tzinfo is None or v.utcoffset() is None:
        raise ValueError("timestamps must include a timezone")
    return v


Sha256Hex = Annotated[str, AfterValidator(_sha256)]
GitObjectId = Annotated[str, AfterValidator(_git_sha)]
OciDigest = Annotated[str, AfterValidator(_oci_digest)]
AwareDatetime = Annotated[datetime, AfterValidator(_aware)]
EntityId = Annotated[str, Field(pattern=ID_RE)]
Name = Annotated[str, Field(pattern=NAME_RE)]
ShortText = Annotated[str, Field(min_length=1, max_length=500)]


def canonical_json(value: Any) -> str:
    """Deterministic JSON used for hashing (sorted keys, no whitespace, UTF-8)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_of(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


# ------------------------------------------------------------------------------------------ enums


class TargetKind(StrEnum):
    SOURCE_REPOSITORY = "source_repository"
    GIT_REVISION = "git_revision"
    ARTIFACT = "artifact"
    CONTAINER_IMAGE = "container_image"
    ISOLATED_REPLICA = "isolated_replica"
    STAGING_ENVIRONMENT = "staging_environment"
    PRODUCTION_ENVIRONMENT = "production_environment"
    MACOS_APP_ISOLATED = "macos_app_isolated"


STATIC_KINDS = frozenset(
    {TargetKind.SOURCE_REPOSITORY, TargetKind.GIT_REVISION, TargetKind.ARTIFACT, TargetKind.CONTAINER_IMAGE}
)
RUNTIME_KINDS = frozenset(set(TargetKind) - STATIC_KINDS)


class TargetRole(StrEnum):
    SOURCE = "source"
    BUILD = "build"
    RUNTIME = "runtime"
    REFERENCE = "reference"


class EnvironmentClass(StrEnum):
    """Where a runtime target runs. Static targets have no environment class."""

    ISOLATED_REPLICA = "isolated_replica"
    STAGING = "staging"
    PRODUCTION = "production"
    MACOS_NATIVE = "macos_native"


class IsolationLevel(StrEnum):
    """Native macOS isolation levels (§2.5). Not to be confused with milestones."""

    I0 = "I0"  # test build in the owner's session — not isolation
    I1 = "I1"  # sandboxed HOME — not security isolation
    I2 = "I2"  # separate macOS user account
    I3 = "I3"  # disposable macOS VM

    @property
    def rank(self) -> int:
        return int(self.value[1])


class PolicyLevel(StrEnum):
    P1 = "P1"  # passive observation
    P2 = "P2"  # non-invasive verification
    P3 = "P3"  # active vulnerability discovery (not passive, not risk-free)
    P4 = "P4"  # interactive exploit validation (per-action approval)
    P5 = "P5"  # autonomous exploit validation inside pre-authorized rules

    @property
    def rank(self) -> int:
        return int(self.value[1])


def policy_min(*levels: PolicyLevel) -> PolicyLevel:
    return min(levels, key=lambda p: p.rank)


class OperationRiskClass(StrEnum):
    """What an operation does to the target (§2.6); decides the minimum isolation."""

    R0_INSPECT = "R0_inspect"  # read-only inspection of a copy; never executes target code
    R1_OBSERVE = "R1_observe"  # executes/contacts the target non-invasively (P1/P2)
    R2_PROBE = "R2_probe"  # crafted input, fuzzing, active discovery (P3)
    R3_VALIDATE = "R3_validate"  # exploit validation (P4/P5)

    @property
    def rank(self) -> int:
        return int(self.value[1])


class Depth(StrEnum):
    QUICK = "quick"
    STANDARD = "standard"
    DEEP = "deep"


class DataModification(StrEnum):
    NONE = "none"
    TEST_DATA_ONLY = "test_data_only"
    CREATES_RECORDS = "creates_records"
    MODIFIES_RECORDS = "modifies_records"


class DataClassification(StrEnum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    PRODUCTION_DATA = "production_data"


class ValueSource(StrEnum):
    """How a reference value in a comparison was obtained (TGT-10)."""

    DEPLOYMENT_MANIFEST = "deployment_manifest"
    REGISTRY = "registry"
    VERSION_ENDPOINT = "version_endpoint"
    MEASURED = "measured"
    OPERATOR_DECLARATION = "operator_declaration"
    UNKNOWN = "unknown"
