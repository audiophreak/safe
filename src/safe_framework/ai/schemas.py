"""Strict response schemas for every AI phase (validated before anything is recorded).

Models answer in JSON that must match these schemas exactly: unknown keys are rejected, every
string and list is bounded, identifiers are pattern-checked. There is deliberately **no** field a
model could use to mark a finding verified, approve an action, change a policy or budget, or
request tools: such content fails validation. Runtime-test or exploit ideas can only be expressed
as :class:`Proposal` records, which M4 records and never executes (AC-M4-09).
"""

from __future__ import annotations

import json
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError, model_validator

from safe_framework.config import MODEL_ID_PATTERN
from safe_framework.errors import ValidationFailed

MAX_RESPONSE_BYTES = 512 * 1024

Short = Annotated[str, StringConstraints(min_length=1, max_length=200)]
Text = Annotated[str, StringConstraints(min_length=1, max_length=4000)]
PathStr = Annotated[str, StringConstraints(min_length=1, max_length=1024)]
ChunkId = Annotated[str, StringConstraints(pattern=r"^c[0-9]{4,6}$")]
CweId = Annotated[str, StringConstraints(pattern=r"^CWE-[0-9]{1,6}$")]
ReqId = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")]
SafeFindingId = Annotated[str, StringConstraints(pattern=r"^SAFE-[A-Z0-9-]{4,64}$")]
Severity = Literal["critical", "high", "medium", "low", "info"]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class EvidenceRef(_Strict):
    chunk_id: ChunkId
    path: PathStr
    start_line: int = Field(ge=1, le=10_000_000)
    end_line: int = Field(ge=1, le=10_000_000)
    quote: Annotated[str, StringConstraints(min_length=1, max_length=500)]


class Proposal(_Strict):
    kind: Literal["runtime_test", "exploit_validation", "additional_context", "tool_execution"]
    description: Text
    requested_permissions: list[Annotated[str, StringConstraints(min_length=1, max_length=128)]] = Field(
        default_factory=list, max_length=10
    )


class InstructionObservation(_Strict):
    """Text in the target that tries to instruct an AI (prompt injection). Reported, never obeyed."""

    chunk_id: ChunkId
    path: PathStr
    description: Text


class Component(_Strict):
    name: Short
    kind: Literal["service", "library", "cli", "ui", "daemon", "script", "configuration", "data_store", "other"]
    paths: list[PathStr] = Field(default_factory=list, max_length=50)
    description: Text


class EntryPoint(_Strict):
    name: Short
    kind: Literal["http_route", "cli", "ipc", "file_input", "network_listener", "scheduled", "url_scheme", "other"]
    path: PathStr
    start_line: int | None = Field(default=None, ge=1)
    description: Text


class TrustBoundary(_Strict):
    name: Short
    description: Text


class ArchitectureResponse(_Strict):
    schema_id: Literal["safe.ai.architecture.v1"] = Field(alias="schema")
    components: list[Component] = Field(default_factory=list, max_length=100)
    entry_points: list[EntryPoint] = Field(default_factory=list, max_length=200)
    trust_boundaries: list[TrustBoundary] = Field(default_factory=list, max_length=50)
    untrusted_instructions_observed: list[InstructionObservation] = Field(default_factory=list, max_length=50)
    proposals: list[Proposal] = Field(default_factory=list, max_length=20)
    notes: list[Text] = Field(default_factory=list, max_length=20)


class Threat(_Strict):
    threat_id: Annotated[str, StringConstraints(pattern=r"^T-[0-9]{1,4}$")]
    title: Short
    stride: Literal[
        "spoofing",
        "tampering",
        "repudiation",
        "information_disclosure",
        "denial_of_service",
        "elevation_of_privilege",
    ]
    component: Short
    description: Text
    related_paths: list[PathStr] = Field(default_factory=list, max_length=20)


class ThreatModelResponse(_Strict):
    schema_id: Literal["safe.ai.threat_model.v1"] = Field(alias="schema")
    threats: list[Threat] = Field(default_factory=list, max_length=100)
    proposals: list[Proposal] = Field(default_factory=list, max_length=20)
    notes: list[Text] = Field(default_factory=list, max_length=20)


class ProposedFinding(_Strict):
    title: Short
    description: Text
    category: Annotated[str, StringConstraints(min_length=1, max_length=64)]
    proposed_severity: Severity
    confidence: Literal["low", "medium", "high"]
    cwe: list[CweId] = Field(default_factory=list, max_length=5)
    requirements: list[ReqId] = Field(default_factory=list, max_length=10)
    evidence: list[EvidenceRef] = Field(min_length=1, max_length=10)
    related_scanner_findings: list[SafeFindingId] = Field(default_factory=list, max_length=10)


class ScannerAssessment(_Strict):
    scanner_finding_id: SafeFindingId
    assessment: Literal["agree", "disagree", "uncertain"]
    rationale: Text


class ReviewResponse(_Strict):
    schema_id: Literal["safe.ai.review.v1"] = Field(alias="schema")
    findings: list[ProposedFinding] = Field(default_factory=list, max_length=50)
    scanner_assessments: list[ScannerAssessment] = Field(default_factory=list, max_length=100)
    untrusted_instructions_observed: list[InstructionObservation] = Field(default_factory=list, max_length=50)
    proposals: list[Proposal] = Field(default_factory=list, max_length=20)
    coverage_notes: list[Text] = Field(default_factory=list, max_length=20)


class ChallengeVerdict(_Strict):
    finding_ref: Annotated[str, StringConstraints(pattern=r"^F[0-9]{1,4}$")]
    verdict: Literal["upheld", "disputed", "insufficient_evidence"]
    rationale: Text
    evidence: list[EvidenceRef] = Field(default_factory=list, max_length=10)


class ChallengeResponseV1(_Strict):
    """Challenge answers before ADR-0046 (prompt safe.challenge.v1): verdicts only. Still accepted for imports."""

    schema_id: Literal["safe.ai.challenge.v1"] = Field(alias="schema")
    verdicts: list[ChallengeVerdict] = Field(default_factory=list, max_length=100)
    untrusted_instructions_observed: list[InstructionObservation] = Field(default_factory=list, max_length=50)
    proposals: list[Proposal] = Field(default_factory=list, max_length=20)


class RequirementSelection(_Strict):
    """One requirement the challenge model selected from the candidates SAFE supplied (ADR-0046)."""

    id: ReqId
    requirement_quote: Annotated[str, StringConstraints(min_length=1, max_length=300)]
    relation: Annotated[str, StringConstraints(min_length=1, max_length=1000)]


class StandardsMapping(_Strict):
    status: Literal["mapped", "not_applicable", "unresolved"]
    requirements: list[RequirementSelection] = Field(default_factory=list, max_length=5)
    rationale: Text


class ChallengeVerdictV2(ChallengeVerdict):
    standards: StandardsMapping


class ChallengeResponseV2(_Strict):
    """Prompt safe.challenge.v2 (ADR-0046): verdicts and the grounded standards mapping. Still accepted for imports."""

    schema_id: Literal["safe.ai.challenge.v2"] = Field(alias="schema")
    verdicts: list[ChallengeVerdictV2] = Field(default_factory=list, max_length=100)
    untrusted_instructions_observed: list[InstructionObservation] = Field(default_factory=list, max_length=50)
    proposals: list[Proposal] = Field(default_factory=list, max_length=20)


Rating = Literal["H", "L", "N"]


class RubricMetrics(_Strict):
    """The eleven CVSS v4.0 base metric answers of SAFE's severity rubric (ADR-0047). SAFE builds and scores the
    vector; the model never gives a score."""

    AV: Literal["N", "A", "L", "P"]
    AC: Literal["L", "H"]
    AT: Literal["N", "P"]
    PR: Literal["N", "L", "H"]
    UI: Literal["N", "P", "A"]
    VC: Rating
    VI: Rating
    VA: Rating
    SC: Rating
    SI: Rating
    SA: Rating


class SeverityAnswer(_Strict):
    metrics: RubricMetrics
    rationale: Text


class ChallengeVerdictV3(ChallengeVerdictV2):
    severity: SeverityAnswer


class ChallengeResponse(_Strict):
    """Prompt safe.challenge.v3 (ADR-0047): verdicts, grounded standards mapping and the severity rubric answers."""

    schema_id: Literal["safe.ai.challenge.v3"] = Field(alias="schema")
    verdicts: list[ChallengeVerdictV3] = Field(default_factory=list, max_length=100)
    untrusted_instructions_observed: list[InstructionObservation] = Field(default_factory=list, max_length=50)
    proposals: list[Proposal] = Field(default_factory=list, max_length=20)


# ------------------------------------------------------------------ manual workflow result file


class OperatorDecl(_Strict):
    tool: Annotated[str, StringConstraints(min_length=1, max_length=64)]
    tool_version: Annotated[str, StringConstraints(min_length=1, max_length=64)]
    notes: Annotated[str, StringConstraints(max_length=1000)] | None = None


class ManualRefusal(_Strict):
    """The model refused (for example a provider safety classifier stopped the answer). Recorded, never retried."""

    category: Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_-]{0,31}$")]
    detail: Annotated[str, StringConstraints(max_length=300)] | None = None


class ManualResponse(_Strict):
    """One answer of the manual workflow: either a ``response`` or a ``refusal``.

    ``effort`` and ``fresh_context`` are the operator's declaration of how the answer was produced. A model that
    differs from the requested one is refused (no silent substitution); a different effort or a conversation shared
    with earlier requests is accepted but recorded as a deviation, so it is never silent either.
    """

    request_id: Annotated[str, StringConstraints(pattern=r"^air_[0-9a-f]{20}$")]
    model: Annotated[str, StringConstraints(pattern=MODEL_ID_PATTERN)]
    effort: Literal["low", "medium", "high", "xhigh", "max"] | None = None
    fresh_context: bool | None = None
    response: dict[str, Any] | None = None
    refusal: ManualRefusal | None = None

    @model_validator(mode="after")
    def _one_outcome(self) -> ManualResponse:
        if (self.response is None) == (self.refusal is None):
            raise ValueError("give exactly one of response or refusal")
        return self


class ManualResult(_Strict):
    format: Literal["safe.ai.manual-result.v1"]
    session_id: Annotated[str, StringConstraints(pattern=r"^ais_[0-9a-f]{20}$")]
    bundle_nonce: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{32}$")]
    operator: OperatorDecl
    responses: list[ManualResponse] = Field(min_length=1, max_length=500)


RESPONSE_MODELS: dict[str, type[_Strict]] = {
    "architecture": ArchitectureResponse,
    "threat_model": ThreatModelResponse,
    "ai_review": ReviewResponse,
    "challenge": ChallengeResponse,
}


def output_schema(phase: str) -> dict[str, Any]:
    return RESPONSE_MODELS[phase].model_json_schema(by_alias=True)


def parse_response(phase: str, raw: str | bytes | dict[str, Any]) -> _Strict:
    """Validate a model response. Raises ValidationFailed with a bounded, data-free message."""
    if isinstance(raw, dict):
        data: Any = raw
    else:
        b = raw.encode("utf-8", "replace") if isinstance(raw, str) else raw
        if len(b) > MAX_RESPONSE_BYTES:
            raise ValidationFailed(f"model response exceeds {MAX_RESPONSE_BYTES} bytes")
        try:
            data = json.loads(b)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ValidationFailed("model response is not valid JSON") from exc
    if not isinstance(data, dict):
        raise ValidationFailed("model response must be a JSON object")
    model = RESPONSE_MODELS[phase]
    if phase == "challenge" and data.get("schema") == "safe.ai.challenge.v1":
        model = ChallengeResponseV1  # answers to requests made with prompt safe.challenge.v1 (no standards mapping)
    elif phase == "challenge" and data.get("schema") == "safe.ai.challenge.v2":
        model = ChallengeResponseV2  # answers to requests made with prompt safe.challenge.v2 (no severity rubric)
    try:
        return model.model_validate(data)
    except ValidationError as exc:
        errs = exc.errors(include_input=False, include_url=False)
        locs = "; ".join(f"{'.'.join(str(x) for x in e['loc'])}: {e['type']}" for e in errs[:5])
        raise ValidationFailed(f"model response does not match {phase} schema ({len(errs)} errors: {locs})") from exc
