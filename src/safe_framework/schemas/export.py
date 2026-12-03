"""JSON Schema (draft 2020-12) generation for the exported models (ADR-0008).

The generated files under ``schemas/`` are committed; a test fails when they drift from the
Pydantic models (the models are the source of truth).
"""

from __future__ import annotations

import json
from pathlib import Path

from pydantic import BaseModel

from safe_framework.ai.disclosure import TargetAIPolicy
from safe_framework.ai.schemas import (
    ArchitectureResponse,
    ChallengeResponse,
    ManualResult,
    ReviewResponse,
    ThreatModelResponse,
)
from safe_framework.dynamic.providers import Interpretation, ProposalSet
from safe_framework.runtime.spec import RuntimeSpec
from safe_framework.schemas import EXPORTED_MODELS
from safe_framework.standards.models import CatalogDescriptor, NormalizedCatalog, Provenance, RequirementResult

SCHEMA_ID_BASE = "https://schemas.safe-assessment-framework.invalid/v1/"
ALL_MODELS: dict[str, type[BaseModel]] = {
    **EXPORTED_MODELS,
    "catalog-descriptor": CatalogDescriptor,
    "normalized-catalog": NormalizedCatalog,
    "catalog-provenance": Provenance,
    "requirement-result": RequirementResult,
    "ai-architecture-response": ArchitectureResponse,
    "ai-threat-model-response": ThreatModelResponse,
    "ai-review-response": ReviewResponse,
    "ai-challenge-response": ChallengeResponse,
    "ai-manual-result": ManualResult,
    "ai-target-policy": TargetAIPolicy,
    "runtime-spec": RuntimeSpec,
    "dynamic-proposals": ProposalSet,
    "dynamic-interpretation": Interpretation,
}


def render_schemas() -> dict[str, str]:
    out: dict[str, str] = {}
    for name, model in sorted(ALL_MODELS.items()):
        schema = model.model_json_schema(mode="validation")
        schema = {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": f"{SCHEMA_ID_BASE}{name}.schema.json",
            **schema,
        }
        out[f"{name}.schema.json"] = json.dumps(schema, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    return out


def write_schemas(directory: Path) -> list[str]:
    directory.mkdir(parents=True, exist_ok=True)
    written = []
    for name, text in render_schemas().items():
        path = directory / name
        if not path.exists() or path.read_text(encoding="utf-8") != text:
            path.write_text(text, encoding="utf-8")
            written.append(name)
    return written


def check_schemas(directory: Path) -> list[str]:
    """Names of schema files that are missing, stale or unexpected."""
    expected = render_schemas()
    problems = [
        n
        for n, t in expected.items()
        if not (directory / n).is_file() or (directory / n).read_text(encoding="utf-8") != t
    ]
    if directory.is_dir():
        problems += [p.name for p in directory.glob("*.schema.json") if p.name not in expected]
    return sorted(problems)
