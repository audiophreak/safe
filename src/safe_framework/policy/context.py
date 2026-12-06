"""Per-target deployment context and contextual severity (M11 C3, G-17, AC-M11-12).

Without a described deployment, SAFE's severity rubric assumes network reachability and no unseen protection, so it
tends to rate one level high (docs/m8-stage-e-results.md). The owner can declare three facts per target:

* ``exposure``: ``local_only`` (same machine, local user), ``adjacent`` (same network segment), ``internet`` or
  ``unspecified``;
* ``authentication``: ``required`` (every entry point sits behind authentication), ``none`` or ``unspecified``;
* ``data_sensitivity``: ``public``, ``internal``, ``confidential``, ``regulated`` or ``unspecified``.

The declaration is the owner's statement, never inferred from the target or a model. ``unspecified`` (the default)
changes nothing and is reported as such. The rules only ever **lower** reachability or impact to what the declared
deployment allows; they never raise a severity above what the evidence supports:

* exposure caps the CVSS v4.0 attack vector (AV) of the rubric: ``local_only`` → at most L, ``adjacent`` → at most A;
* ``authentication: required`` raises privileges required (PR) from N to L;
* ``data_sensitivity: public`` caps the vulnerable system's confidentiality impact (VC) at L;
* scanner findings of network-delivered weakness families (cross-site scripting, request forgery, SSRF, open
  redirect, session handling) on a ``local_only`` target get a contextual severity one level lower than the rule's.

The stored severity, the finding status and its evidence class never change; reports show the contextual severity
and its basis beside the original. Gates keep using the original severity (conservative).
"""

from __future__ import annotations

import json
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

Exposure = Literal["unspecified", "local_only", "adjacent", "internet"]
Authentication = Literal["unspecified", "none", "required"]
DataSensitivity = Literal["unspecified", "public", "internal", "confidential", "regulated"]

METHOD = "safe.deployment-context.v1 (docs: policy/context.py; owner-declared, only ever lowers)"
_AV_ORDER = ("P", "L", "A", "N")  # least to most exposed
_EXPOSURE_AV = {"local_only": "L", "adjacent": "A", "internet": "N"}
_LEVELS = ("info", "low", "medium", "high", "critical")
NETWORK_DELIVERED = frozenset({"xss", "csrf", "ssrf", "open-redirect", "session"})


class DeploymentContext(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    exposure: Exposure = "unspecified"
    authentication: Authentication = "unspecified"
    data_sensitivity: DataSensitivity = "unspecified"

    @property
    def specified(self) -> bool:
        return self != DeploymentContext()

    @classmethod
    def from_json(cls, raw: str | None) -> DeploymentContext:
        return cls(**json.loads(raw)) if raw else cls()


def adjust_metrics(metrics: dict[str, str], ctx: DeploymentContext) -> tuple[dict[str, str], list[str]]:
    """Apply the declared context to rubric metrics. Returns the adjusted metrics and one line per change."""
    out = dict(metrics)
    notes: list[str] = []
    cap = _EXPOSURE_AV.get(ctx.exposure)
    av = out.get("AV")
    if cap and av in _AV_ORDER and _AV_ORDER.index(av) > _AV_ORDER.index(cap):
        out["AV"] = cap
        notes.append(f"AV {av}→{cap}: declared exposure {ctx.exposure}")
    if ctx.authentication == "required" and out.get("PR") == "N":
        out["PR"] = "L"
        notes.append("PR N→L: declared authentication required in front of every entry point")
    if ctx.data_sensitivity == "public" and out.get("VC") == "H":
        out["VC"] = "L"
        notes.append("VC H→L: declared data sensitivity public")
    return out, notes


def contextual_scanner_severity(severity: str, families: set[str], ctx: DeploymentContext) -> tuple[str, str | None]:
    """(contextual severity, basis or None) for a rule-level scanner severity."""
    if ctx.exposure == "local_only" and families & NETWORK_DELIVERED and severity in _LEVELS[2:]:
        lower = _LEVELS[_LEVELS.index(severity) - 1]
        return lower, f"one level lower: network-delivered weakness on a target declared local_only ({METHOD})"
    return severity, None


def as_record(ctx: DeploymentContext) -> dict[str, Any]:
    return {**ctx.model_dump(), "specified": ctx.specified, "method": METHOD}
