"""Finding fields added by the amendment (EVD-07…09): target identities, validation state and
production applicability. The complete finding schema is delivered with findings in M7."""

from __future__ import annotations

from pydantic import Field, model_validator

from safe_framework.schemas.approvals import ValidationState
from safe_framework.schemas.common import EntityId, StrictModel
from safe_framework.schemas.targets import ProductionApplicability

VERIFICATION_STATUSES = (
    "CONFIRMED_RUNTIME",
    "CONFIRMED_SOURCE",
    "SUSPECTED",
    "SCANNER_OBSERVATION",
    "UNTESTED_HYPOTHESIS",
    "CONTROL_DEFICIENCY",
    "NOT_APPLICABLE",
    "NOT_TESTED",
)


class FindingTargetingFields(StrictModel):
    finding_id: str = Field(pattern=r"^SAFE-[A-Z2-7]{16}$")
    verification_status: str = Field(pattern="^(" + "|".join(VERIFICATION_STATUSES) + ")$")
    validation_state: ValidationState = ValidationState.NOT_REQUESTED
    target_identity_ids: tuple[EntityId, ...] = Field(min_length=1)
    runtime_evidence: bool = False
    production_applicability: ProductionApplicability | None = None
    environment_difference_ids: tuple[EntityId, ...] = ()
    runtime_confirmation_evidence_ids: tuple[EntityId, ...] = ()

    @model_validator(mode="after")
    def _rules(self) -> FindingTargetingFields:
        if self.runtime_evidence and self.production_applicability is None:
            raise ValueError("findings derived from runtime evidence carry a production applicability rating (EVD-09)")
        if not self.runtime_evidence and self.production_applicability is not None:
            raise ValueError("production applicability applies to runtime findings only")
        if (
            self.production_applicability is not None
            and self.production_applicability is not ProductionApplicability.APPLIES_AS_TESTED
            and not self.environment_difference_ids
        ):
            raise ValueError("a reduced applicability rating must cite the differences that determined it")
        if self.verification_status == "CONFIRMED_RUNTIME" and not self.runtime_confirmation_evidence_ids:
            # Approval or model narrative never confirms a finding (APR, AIDYN-04): evidence does.
            raise ValueError("CONFIRMED_RUNTIME requires runtime confirmation evidence ids")
        if self.validation_state is ValidationState.VALIDATED and self.verification_status != "CONFIRMED_RUNTIME":
            raise ValueError("a VALIDATED finding is CONFIRMED_RUNTIME through engine evidence rules")
        return self
