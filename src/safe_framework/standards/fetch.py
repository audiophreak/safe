"""HTTPS retrieval of official catalog artifacts (standards-strategy §3).

Only the descriptor's URL is fetched, over HTTPS, from an allowlist of official hosts; redirects
are followed manually and each hop is re-checked against the allowlist; the body is size-limited
while streaming. Requests carry a generic client name and no user data. Retrieval is an explicit
owner action (``safe standards import --fetch``); SAFE never fetches catalogs in the background.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

import httpx

from safe_framework.errors import AuthorizationDenied, SafeError, ValidationFailed
from safe_framework.standards.models import CatalogDescriptor
from safe_framework.standards.parsers import MAX_ARTIFACT_BYTES
from safe_framework.version import __version__

OFFICIAL_HOSTS = frozenset(
    {
        "github.com",
        "codeload.github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "raw.githubusercontent.com",
        "cwe.mitre.org",
        "www.first.org",
        "owasp.org",
    }
)
MAX_REDIRECTS = 5
TIMEOUT = httpx.Timeout(30.0, connect=10.0)


@dataclass(frozen=True)
class Fetched:
    data: bytes
    final_url: str
    metadata: dict[str, str]


def _check_url(url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise AuthorizationDenied("catalog artifacts are fetched over HTTPS only")
    if parts.hostname not in OFFICIAL_HOSTS or parts.username or parts.password or parts.port not in (None, 443):
        raise AuthorizationDenied(f"host {parts.hostname!r} is not an allowlisted official catalog host")


def fetch_artifact(d: CatalogDescriptor, client: httpx.Client | None = None) -> Fetched:
    if d.components:
        raise ValidationFailed(f"{d.catalog_id} is a multi-file artifact; use fetch_components")
    return _fetch(d, d.source_url, client)


def fetch_components(d: CatalogDescriptor, client: httpx.Client | None = None) -> dict[str, Fetched]:
    if not d.components:
        raise ValidationFailed(f"{d.catalog_id} is a single-file artifact")
    return {c.name: _fetch(d, c.source_url, client) for c in d.components}


def _fetch(d: CatalogDescriptor, start_url: str, client: httpx.Client | None) -> Fetched:
    if d.synthetic:
        raise ValidationFailed("synthetic catalogs are never fetched")
    own = client is None
    http = client or httpx.Client(timeout=TIMEOUT, follow_redirects=False, trust_env=False)
    url = start_url
    try:
        for _ in range(MAX_REDIRECTS + 1):
            _check_url(url)
            with http.stream(
                "GET", url, headers={"User-Agent": f"SAFE-standards-importer/{__version__}", "Accept": "*/*"}
            ) as resp:
                if resp.status_code in (301, 302, 303, 307, 308):
                    loc = resp.headers.get("location")
                    if not loc:
                        raise SafeError("redirect without a location", code="fetch_failed")
                    url = urljoin(url, loc)
                    continue
                if resp.status_code != 200:
                    raise SafeError(f"catalog download failed with HTTP {resp.status_code}", code="fetch_failed")
                declared = resp.headers.get("content-length")
                if declared and declared.isdigit() and int(declared) > MAX_ARTIFACT_BYTES:
                    raise ValidationFailed("catalog artifact exceeds the size limit")
                chunks: list[bytes] = []
                total = 0
                for chunk in resp.iter_bytes():
                    total += len(chunk)
                    if total > MAX_ARTIFACT_BYTES:
                        raise ValidationFailed("catalog artifact exceeds the size limit")
                    chunks.append(chunk)
                meta = {
                    k: resp.headers[k]
                    for k in ("content-type", "etag", "last-modified", "content-length")
                    if k in resp.headers
                }
                meta["status"] = str(resp.status_code)
                return Fetched(b"".join(chunks), url, meta)
        raise SafeError("too many redirects", code="fetch_failed")
    except httpx.HTTPError as exc:
        raise SafeError(f"catalog download failed: {exc.__class__.__name__}", code="fetch_failed") from exc
    finally:
        if own:
            http.close()
