"""SAFE-authored applicability profiles (``standards/profiles/*.yaml``) and assessment binding.

A profile selects requirements per catalog (cumulative level, sections, ids, justified additions,
justified exclusions, applicability uncertainty). Binding a profile to an assessment stores the
whole profile document, so later coverage for that assessment never depends on the profile files
shipped with a newer SAFE build (historical reproducibility).
"""

from __future__ import annotations

import json
import sqlite3
from importlib import resources

import yaml
from pydantic import ValidationError

from safe_framework.errors import NotFound, ValidationFailed
from safe_framework.schemas.common import canonical_json, sha256_of
from safe_framework.standards.coverage import ApplicabilityProfile, applicable_requirements
from safe_framework.standards.models import NormalizedCatalog
from safe_framework.timeutil import now_iso

MAX_PROFILE_BYTES = 64 * 1024


def parse_profile(text: str, *, name: str = "profile") -> ApplicabilityProfile:
    if len(text.encode()) > MAX_PROFILE_BYTES:
        raise ValidationFailed(f"{name}: profile too large")
    try:
        return ApplicabilityProfile.model_validate(yaml.safe_load(text))
    except (yaml.YAMLError, ValidationError) as exc:
        raise ValidationFailed(f"{name}: invalid applicability profile: {exc}") from exc


def load_profiles() -> dict[str, ApplicabilityProfile]:
    out: dict[str, ApplicabilityProfile] = {}
    base = resources.files("safe_framework.standards") / "profiles"
    for entry in sorted(base.iterdir(), key=lambda e: e.name):
        if entry.name.endswith(".yaml"):
            p = parse_profile(entry.read_text(encoding="utf-8"), name=entry.name)
            if p.profile_id in out:
                raise ValidationFailed(f"duplicate applicability profile {p.profile_id}")
            out[p.profile_id] = p
    return out


def get_profile(profile_id: str) -> ApplicabilityProfile:
    profiles = load_profiles()
    if profile_id not in profiles:
        raise NotFound(f"no applicability profile {profile_id!r}", code="profile_unknown")
    return profiles[profile_id]


def profile_sha256(profile: ApplicabilityProfile) -> str:
    return sha256_of(profile.model_dump(mode="json"))


def check_profile_against(profile: ApplicabilityProfile, catalogs: dict[str, NormalizedCatalog]) -> None:
    """Every catalog the profile selects must be pinned, and every id it names must exist there."""
    for sel in profile.selections:
        cat = catalogs.get(sel.catalog_id)
        if cat is None:
            raise ValidationFailed(
                f"profile {profile.profile_id} selects {sel.catalog_id}, which the assessment does not pin",
                code="profile_catalog_not_pinned",
            )
        try:
            applicable_requirements(cat, sel)
        except ValueError as exc:
            raise ValidationFailed(f"profile {profile.profile_id}: {exc}") from exc


def bind_profile(conn: sqlite3.Connection, assessment_id: str, profile: ApplicabilityProfile) -> None:
    """Record the binding inside the caller's write transaction (assessment creation)."""
    conn.execute(
        "INSERT INTO assessment_profile_bindings(assessment_id, profile_id, profile_version, profile_sha256,"
        " profile_json, bound_at) VALUES (?,?,?,?,?,?)",
        (
            assessment_id,
            profile.profile_id,
            profile.version,
            profile_sha256(profile),
            canonical_json(profile.model_dump(mode="json")),
            now_iso(),
        ),
    )


def bound_profile(conn: sqlite3.Connection, assessment_id: str) -> ApplicabilityProfile | None:
    row = conn.execute(
        "SELECT profile_sha256, profile_json FROM assessment_profile_bindings WHERE assessment_id=?", (assessment_id,)
    ).fetchone()
    if row is None:
        return None
    profile = ApplicabilityProfile.model_validate(json.loads(row["profile_json"]))
    if profile_sha256(profile) != row["profile_sha256"]:
        raise ValidationFailed("stored applicability profile does not match its recorded hash", code="profile_tampered")
    return profile
