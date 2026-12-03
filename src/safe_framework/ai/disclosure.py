"""Per-target AI disclosure policies (what may leave the machine, under which retention terms).

The default for every target is ``disabled``: no AI processing at all. The owner opts in per
target. Credentials are always a prohibited category; it cannot be removed. Provider/model
retention compatibility is checked here, fail closed: SAFE can verify zero data retention only for
the offline fake provider, so a target that requires it can use nothing else. Fable 5.2 in
particular requires 30-day retention and is never offered for such a target.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from typing import Annotated, Literal

from pydantic import Field, StringConstraints, model_validator

from safe_framework.ai.catalog import ModelSpec
from safe_framework.errors import NotFound
from safe_framework.schemas.common import StrictModel, canonical_json, sha256_of
from safe_framework.store import repo
from safe_framework.store.db import write_tx
from safe_framework.timeutil import now_iso

DisclosureMode = Literal["disabled", "public_code", "authorized_private_code", "redacted_evidence_only"]
Retention = Literal["standard", "zero_data_retention"]
ProhibitedCategory = Literal["credentials", "personal_data", "data_files", "infrastructure_configuration"]
Glob = Annotated[str, StringConstraints(min_length=1, max_length=256, pattern=r"^[^\x00]+$")]


class TargetAIPolicy(StrictModel):
    mode: DisclosureMode = "disabled"
    retention: Retention = "standard"
    prohibited: tuple[ProhibitedCategory, ...] = ("credentials",)
    exclude_paths: tuple[Glob, ...] = Field(default=(), max_length=200)
    authorized_by: str | None = Field(default=None, max_length=120)
    authorized_at: str | None = Field(default=None, max_length=64)
    note: str | None = Field(default=None, max_length=1000)

    @model_validator(mode="after")
    def _rules(self) -> TargetAIPolicy:
        if "credentials" not in self.prohibited:
            raise ValueError("the credentials category is always prohibited and cannot be removed")
        if self.mode == "authorized_private_code" and (not self.authorized_by or not self.authorized_at):
            raise ValueError("authorized_private_code requires authorized_by and authorized_at")
        return self

    @property
    def sha256(self) -> str:
        return sha256_of(self.model_dump(mode="json"))


DEFAULT_POLICY = TargetAIPolicy()


def get_policy(conn: sqlite3.Connection, target_id: str) -> TargetAIPolicy:
    row = conn.execute("SELECT policy_json FROM ai_target_policies WHERE target_id=?", (target_id,)).fetchone()
    if row is None:
        return DEFAULT_POLICY
    return TargetAIPolicy.model_validate_json(row["policy_json"])


def set_policy(conn: sqlite3.Connection, target_id: str, policy: TargetAIPolicy, *, actor: str) -> TargetAIPolicy:
    if conn.execute("SELECT 1 FROM targets WHERE id=?", (target_id,)).fetchone() is None:
        raise NotFound("target not found")
    with write_tx(conn):
        conn.execute(
            "INSERT INTO ai_target_policies(target_id, mode, retention, policy_json, policy_sha256, updated_by,"
            " updated_at) VALUES (?,?,?,?,?,?,?) ON CONFLICT(target_id) DO UPDATE SET mode=excluded.mode,"
            " retention=excluded.retention, policy_json=excluded.policy_json, policy_sha256=excluded.policy_sha256,"
            " updated_by=excluded.updated_by, updated_at=excluded.updated_at",
            (
                target_id,
                policy.mode,
                policy.retention,
                canonical_json(policy.model_dump(mode="json")),
                policy.sha256,
                actor,
                now_iso(),
            ),
        )
        repo.append_event(
            conn,
            None,
            "security",
            {
                "message": "AI disclosure policy changed",
                "target_id": target_id,
                "mode": policy.mode,
                "retention": policy.retention,
                "actor": actor,
            },
        )
    return policy


@dataclass(frozen=True)
class DisclosureCheck:
    allowed: bool
    reason: str


def check_disclosure(policy: TargetAIPolicy, provider: str, spec: ModelSpec) -> DisclosureCheck:
    """May material from this target be processed by ``provider``/``spec`` at all?"""
    if policy.mode == "disabled":
        return DisclosureCheck(False, "AI processing is disabled for this target (set a disclosure policy first)")
    if provider == "fake":
        return DisclosureCheck(True, "offline fake provider: nothing leaves this machine")
    if policy.retention == "zero_data_retention":
        if spec.retention == "requires_30d":
            return DisclosureCheck(
                False, f"{spec.model_id} requires 30-day data retention; the target requires zero data retention"
            )
        return DisclosureCheck(
            False,
            f"the target requires zero data retention and SAFE cannot verify it for {provider}/{spec.model_id} "
            "(only the offline fake provider qualifies)",
        )
    return DisclosureCheck(True, f"disclosure mode {policy.mode}; provider retention: {spec.retention}")
