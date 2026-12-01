"""Authorization manifests (DYN-04): the owner's explicit, time-bounded testing authorization.

M1 validates, hashes and records manifests and enforces their expiry at preflight and resume.
Dynamic testing itself is not implemented until M5; a manifest that authorizes it does not make
the dynamic phase run in M1 (the phase is reported NOT TESTED / not available).
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
from datetime import datetime
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from safe_framework.errors import AuthorizationDenied, ValidationFailed
from safe_framework.timeutil import utcnow

MAX_MANIFEST_BYTES = 64 * 1024
TEST_SUFFIXES = (".test", ".localhost", ".internal", ".example")


def _is_test_host(host: str) -> bool:
    h = host.strip("[]").lower()
    if h == "localhost" or h.endswith(TEST_SUFFIXES):
        return True
    try:
        addr = ipaddress.ip_address(h)
    except ValueError:
        return False
    return addr.is_loopback or addr.is_private


class ManifestTarget(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    name: str = Field(min_length=1, max_length=64)
    base_url: str = Field(min_length=1, max_length=512)

    @field_validator("base_url")
    @classmethod
    def _isolated_only(cls, v: str) -> str:
        parts = urlsplit(v)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("base_url must be an http(s) URL")
        if not _is_test_host(parts.hostname):
            raise ValueError("dynamic targets must be loopback, private-network or reserved test hosts")
        return v


class AuthorizationManifest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    schema_version: Literal[1] = 1
    scope: str = Field(min_length=1, max_length=2000)
    authorized_by: str = Field(min_length=1, max_length=200)
    authorized_at: datetime
    valid_until: datetime
    dynamic_testing: bool = False
    targets: tuple[ManifestTarget, ...] = ()
    egress_allowlist: tuple[str, ...] = ()
    max_requests_per_second: float = Field(default=5.0, gt=0, le=100)

    @model_validator(mode="after")
    def _consistent(self) -> AuthorizationManifest:
        if self.authorized_at.tzinfo is None or self.valid_until.tzinfo is None:
            raise ValueError("authorized_at and valid_until must include a timezone")
        if self.valid_until <= self.authorized_at:
            raise ValueError("valid_until must be after authorized_at")
        if self.dynamic_testing and not self.targets:
            raise ValueError("dynamic_testing requires at least one target")
        for host in self.egress_allowlist:
            if not _is_test_host(host):
                raise ValueError(f"egress host {host!r} is not an isolated test host")
        return self


def canonical(manifest: AuthorizationManifest) -> tuple[str, str]:
    text = json.dumps(manifest.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    return text, hashlib.sha256(text.encode()).hexdigest()


def parse_manifest(data: object) -> AuthorizationManifest:
    try:
        return AuthorizationManifest.model_validate(data)
    except ValidationError as exc:
        msgs = "; ".join(
            f"{'.'.join(str(x) for x in e['loc']) or '<root>'}: {e['msg']}"
            for e in exc.errors(include_input=False, include_url=False)
        )
        raise ValidationFailed(f"invalid authorization manifest: {msgs}") from exc


def load_manifest_file(path: Path) -> AuthorizationManifest:
    if not path.is_file() or path.is_symlink():
        raise ValidationFailed("authorization manifest must be a regular file")
    raw = path.read_bytes()
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ValidationFailed("authorization manifest is too large")
    try:
        data = yaml.safe_load(raw.decode("utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        raise ValidationFailed("authorization manifest is not valid YAML") from exc
    return parse_manifest(data)


def ensure_current(manifest: AuthorizationManifest) -> None:
    now = utcnow()
    if manifest.authorized_at > now:
        raise AuthorizationDenied("authorization manifest is not yet valid")
    if manifest.valid_until <= now:
        raise AuthorizationDenied("authorization manifest has expired; a new authorization is required")
