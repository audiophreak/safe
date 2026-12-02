"""Network destination policy (NET-01…05; targets-and-testing-policies §4.4).

``check_destination`` is the pure decision the M5 egress proxy applies to *every hop*: the first
request, every redirect target (never auto-followed) and every DNS resolution (pinned per action,
re-validated when it changes). M2 delivers the schema and the decision function only; no proxy
and no network access exist yet.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from enum import StrEnum
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, field_validator, model_validator

from safe_framework.schemas.common import Name, StrictModel

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
ALL_METHODS = SAFE_METHODS | {"POST", "PUT", "PATCH", "DELETE"}
DEFAULT_PORTS = {"http": 80, "https": 443}
CLOUD_METADATA = (ipaddress.ip_network("169.254.169.254/32"), ipaddress.ip_network("fd00:ec2::254/128"))


class Destination(StrictModel):
    target_name: Name
    scheme: Literal["http", "https"]
    host: str = Field(min_length=1, max_length=253, pattern=r"^[A-Za-z0-9.\-\[\]:]+$")
    port: int = Field(ge=1, le=65535)
    methods: frozenset[str] = Field(min_length=1)
    #: Addresses/CIDRs the host may resolve to. Loopback, link-local (incl. cloud metadata),
    #: multicast and unspecified addresses are only allowed when listed here explicitly.
    allowed_addresses: tuple[str, ...] = Field(min_length=1)
    path_prefixes: tuple[str, ...] = ("/",)

    @field_validator("host")
    @classmethod
    def _lower(cls, v: str) -> str:
        return v.lower().strip("[]")

    @field_validator("methods")
    @classmethod
    def _methods(cls, v: frozenset[str]) -> frozenset[str]:
        up = frozenset(m.upper() for m in v)
        unknown = up - ALL_METHODS
        if unknown:
            raise ValueError(f"unsupported methods: {sorted(unknown)}")
        return up

    @field_validator("allowed_addresses")
    @classmethod
    def _cidrs(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        for a in v:
            net = ipaddress.ip_network(a, strict=False)
            if net.prefixlen == 0:
                raise ValueError("an allowed address range may not be the whole address space")
        return v

    @field_validator("path_prefixes")
    @classmethod
    def _paths(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        if any(not p.startswith("/") for p in v):
            raise ValueError("path prefixes start with '/'")
        return v


class DestinationPolicy(StrictModel):
    destinations: tuple[Destination, ...] = Field(min_length=1)
    redirects: Literal["reevaluate_never_follow"] = "reevaluate_never_follow"
    dns: Literal["proxy_resolved_pinned_per_action"] = "proxy_resolved_pinned_per_action"
    stop_on_unexpected_response: Literal[True] = True

    @model_validator(mode="after")
    def _unique(self) -> DestinationPolicy:
        keys = [(d.scheme, d.host, d.port) for d in self.destinations]
        if len(keys) != len(set(keys)):
            raise ValueError("duplicate destination (scheme, host, port)")
        return self


class DestinationDecision(StrEnum):
    ALLOWED = "allowed"
    OUT_OF_SCOPE = "destination_out_of_scope"
    METHOD_NOT_ALLOWED = "method_not_allowed"
    PATH_NOT_ALLOWED = "path_not_allowed"
    ADDRESS_NOT_ALLOWED = "address_not_allowed"
    FORBIDDEN_ADDRESS_CLASS = "forbidden_address_class"
    RESOLUTION_CHANGED = "resolution_changed"
    INVALID_URL = "invalid_url"
    NO_RESOLUTION = "no_resolution"


@dataclass(frozen=True)
class DestinationCheck:
    decision: DestinationDecision
    detail: str = ""

    @property
    def allowed(self) -> bool:
        return self.decision is DestinationDecision.ALLOWED


def _forbidden_class(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    if any(addr in n for n in CLOUD_METADATA):
        return "cloud-metadata"
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "link-local"
    if addr.is_multicast:
        return "multicast"
    if addr.is_unspecified:
        return "unspecified"
    return None


def _explicitly_listed(addr: ipaddress.IPv4Address | ipaddress.IPv6Address, allowed: tuple[str, ...]) -> bool:
    for a in allowed:
        net = ipaddress.ip_network(a, strict=False)
        if net.num_addresses == 1 and addr in net:
            return True
    return False


def check_destination(
    policy: DestinationPolicy,
    url: str,
    method: str,
    resolved: tuple[str, ...],
    *,
    pinned: tuple[str, ...] | None = None,
) -> DestinationCheck:
    """Decide one hop. ``pinned`` is the action's earlier resolution, if any (NET-03)."""
    try:
        parts = urlsplit(url)
        port = parts.port or DEFAULT_PORTS.get(parts.scheme, 0)
    except ValueError:
        return DestinationCheck(DestinationDecision.INVALID_URL)
    if parts.scheme not in DEFAULT_PORTS or not parts.hostname or parts.username or parts.password:
        return DestinationCheck(DestinationDecision.INVALID_URL)
    host = parts.hostname.lower()
    match = next((d for d in policy.destinations if (d.scheme, d.host, d.port) == (parts.scheme, host, port)), None)
    if match is None:
        return DestinationCheck(DestinationDecision.OUT_OF_SCOPE, f"{parts.scheme}://{host}:{port}")
    if method.upper() not in match.methods:
        return DestinationCheck(DestinationDecision.METHOD_NOT_ALLOWED, method.upper())
    path = parts.path or "/"
    if not any(path.startswith(p) for p in match.path_prefixes):
        return DestinationCheck(DestinationDecision.PATH_NOT_ALLOWED, path)
    if not resolved:
        return DestinationCheck(DestinationDecision.NO_RESOLUTION)
    # A changed resolution is usable only after every address is re-validated below (NET-03).
    changed = pinned is not None and set(resolved) != set(pinned)
    for raw in resolved:
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError:
            return DestinationCheck(DestinationDecision.ADDRESS_NOT_ALLOWED, "unparseable address")
        cls = _forbidden_class(addr)
        if cls is not None and not _explicitly_listed(addr, match.allowed_addresses):
            return DestinationCheck(DestinationDecision.FORBIDDEN_ADDRESS_CLASS, cls)
        if not any(addr in ipaddress.ip_network(a, strict=False) for a in match.allowed_addresses):
            return DestinationCheck(
                DestinationDecision.RESOLUTION_CHANGED if changed else DestinationDecision.ADDRESS_NOT_ALLOWED, raw
            )
    return DestinationCheck(DestinationDecision.ALLOWED, "resolution changed; re-validated" if changed else "")


def check_redirect(
    policy: DestinationPolicy, current_url: str, location: str, method: str, resolved: tuple[str, ...]
) -> DestinationCheck:
    """A redirect target is a *new* destination; it is evaluated, never followed implicitly (NET-02)."""
    from urllib.parse import urljoin

    return check_destination(policy, urljoin(current_url, location), method, resolved)
