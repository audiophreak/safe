"""Pinned runtime base images (digest-pinned, never pulled implicitly).

M5 uses one official upstream image, already present in the local Docker image store, for the
synthetic reference applications, the ingress gateway, the isolation probe and the synthetic
service substitutes. Target Dockerfiles may only build ``FROM`` an allowlisted digest. Anything else
is refused rather than pulled. Pulling a missing base image is an explicit owner action, which is
not authorized in M5.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from safe_framework.errors import AuthorizationDenied, ValidationFailed
from safe_framework.runtime.docker import Docker

BASE_IMAGE_REPO = "nginxinc/nginx-unprivileged"
BASE_IMAGE_DIGEST = "sha256:f5116ed4606f3eb015dd4a8e28cb9b351476dc0ad4bc6e9f93b19cec130cdf03"
BASE_IMAGE_REF = f"{BASE_IMAGE_REPO}@{BASE_IMAGE_DIGEST}"


@dataclass(frozen=True)
class RuntimeImage:
    key: str
    ref: str
    version: str
    publisher: str
    licence: str
    platform: str
    size_bytes: int
    user: str
    purpose: str


RUNTIME_IMAGES: dict[str, RuntimeImage] = {
    "nginx-unprivileged-njs": RuntimeImage(
        "nginx-unprivileged-njs",
        BASE_IMAGE_REF,
        "1.30.6-alpine (image revision bb73931)",
        "NGINX / F5 (official docker-nginx-unprivileged)",
        "Apache-2.0 (Dockerfiles); nginx BSD-2-Clause",
        "linux/arm64",
        90_291_445,
        "101",
        "synthetic reference apps (njs), ingress gateway, isolation probe, synthetic service substitutes",
    ),
}
ALLOWED_BASES = frozenset(i.ref for i in RUNTIME_IMAGES.values())


def image_status(docker: Docker) -> list[dict[str, object]]:
    out: list[dict[str, object]] = []
    for img in RUNTIME_IMAGES.values():
        data = docker.inspect(img.ref, kind="image")
        digests = (data or {}).get("RepoDigests") or []
        present = data is not None and img.ref in digests
        out.append(
            {
                "key": img.key,
                "ref": img.ref,
                "present": present,
                "version": img.version,
                "publisher": img.publisher,
                "licence": img.licence,
                "size_bytes": img.size_bytes,
                "platform": f"{(data or {}).get('Os')}/{(data or {}).get('Architecture')}" if data else None,
                "reason": "present locally (digest verified)"
                if present
                else "missing: SAFE never pulls images; pulling this exact digest is an explicit owner action",
            }
        )
    return out


def require_base(docker: Docker, ref: str = BASE_IMAGE_REF) -> None:
    data = docker.inspect(ref, kind="image")
    if data is None or ref not in (data.get("RepoDigests") or []):
        raise AuthorizationDenied(
            f"pinned base image {ref} is not present locally; SAFE does not pull images "
            "without an explicit owner authorization"
        )


_FROM = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?\s*$", re.I)
_FORBIDDEN = (
    (re.compile(r"^\s*ADD\s+(?:--\S+\s+)*(?:https?|git)://", re.I | re.M), "ADD from a remote URL"),
    (re.compile(r"--mount=type=(?:secret|ssh|cache|bind)", re.I), "RUN --mount (secret/ssh/cache/bind)"),
    (re.compile(r"--network=(?:host|default)", re.I), "RUN --network"),
    (re.compile(r"--security=insecure", re.I), "RUN --security=insecure"),
    (re.compile(r"^\s*ONBUILD\b", re.I | re.M), "ONBUILD"),
)


def validate_dockerfile(text: str) -> list[str]:
    """Check a target Dockerfile *before* building (it is untrusted). Returns the base refs it uses."""
    if len(text) > 64 * 1024:
        raise ValidationFailed("Dockerfile is too large")
    for pat, what in _FORBIDDEN:
        if pat.search(text):
            raise AuthorizationDenied(f"Dockerfile uses a forbidden feature: {what}")
    stages: set[str] = set()
    bases: list[str] = []
    for line in text.splitlines():
        if not line.strip().upper().startswith("FROM"):
            continue
        m = _FROM.match(line)
        if m is None:
            raise ValidationFailed("unparseable FROM line")
        ref, alias = m.group(1), m.group(2)
        if ref not in stages and ref not in ALLOWED_BASES:
            raise AuthorizationDenied(
                f"base image {ref} is not an allowlisted, digest-pinned runtime image "
                "(moved tags and unpinned images are refused)"
            )
        bases.append(ref)
        if alias:
            stages.add(alias)
    if not bases:
        raise ValidationFailed("Dockerfile has no FROM line")
    return bases
