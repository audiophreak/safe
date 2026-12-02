"""M2 data contracts for assessment targets, testing policies and approvals.

Schemas only: nothing here performs runtime testing, network access or exploit execution
(targets-and-testing-policies §10). ``EXPORTED_MODELS`` lists the models whose JSON Schemas
(draft 2020-12) are generated into ``schemas/`` at the repository root.
"""

from __future__ import annotations

from pydantic import BaseModel

from safe_framework.policy.manifest import AuthorizationManifest
from safe_framework.schemas.approvals import ApprovalDecision, ApprovalRequest, ExecutionUse
from safe_framework.schemas.findings import FindingTargetingFields
from safe_framework.schemas.manifest_v2 import AuthorizationManifestV2
from safe_framework.schemas.network import DestinationPolicy
from safe_framework.schemas.policy import OperationSpec, TestingConfiguration
from safe_framework.schemas.targets import (
    AssessmentTargetSet,
    Correlation,
    EnvironmentDifference,
    EnvironmentLifecycle,
    ReplicaProductionComparison,
    RuntimeEnvironment,
    TargetIdentity,
)

EXPORTED_MODELS: dict[str, type[BaseModel]] = {
    "target-identity": TargetIdentity,
    "assessment-target-set": AssessmentTargetSet,
    "runtime-environment": RuntimeEnvironment,
    "environment-lifecycle": EnvironmentLifecycle,
    "environment-difference": EnvironmentDifference,
    "replica-production-comparison": ReplicaProductionComparison,
    "correlation": Correlation,
    "testing-configuration": TestingConfiguration,
    "operation-spec": OperationSpec,
    "destination-policy": DestinationPolicy,
    "authorization-manifest-v1": AuthorizationManifest,
    "authorization-manifest-v2": AuthorizationManifestV2,
    "approval-request": ApprovalRequest,
    "approval-decision": ApprovalDecision,
    "approval-execution-use": ExecutionUse,
    "finding-targeting-fields": FindingTargetingFields,
}

__all__ = ["EXPORTED_MODELS"]
