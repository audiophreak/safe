"""Committed catalog descriptors (``standards/descriptors/*.yaml``), reviewed like code."""

from __future__ import annotations

from importlib import resources

import yaml
from pydantic import ValidationError

from safe_framework.errors import NotFound, ValidationFailed
from safe_framework.standards.models import CatalogDescriptor

MAX_DESCRIPTOR_BYTES = 32 * 1024


def parse_descriptor(text: str, *, name: str = "descriptor") -> CatalogDescriptor:
    if len(text.encode()) > MAX_DESCRIPTOR_BYTES:
        raise ValidationFailed(f"{name}: descriptor too large")
    try:
        data = yaml.safe_load(text)
        return CatalogDescriptor.model_validate(data)
    except (yaml.YAMLError, ValidationError) as exc:
        raise ValidationFailed(f"{name}: invalid catalog descriptor: {exc}") from exc


def load_descriptors() -> dict[str, CatalogDescriptor]:
    out: dict[str, CatalogDescriptor] = {}
    base = resources.files("safe_framework.standards") / "descriptors"
    for entry in sorted(base.iterdir(), key=lambda e: e.name):
        if not entry.name.endswith(".yaml"):
            continue
        d = parse_descriptor(entry.read_text(encoding="utf-8"), name=entry.name)
        if d.catalog_id in out:
            raise ValidationFailed(f"duplicate descriptor for {d.catalog_id}")
        out[d.catalog_id] = d
    return out


def archived_descriptor(catalog_id: str, version: str) -> CatalogDescriptor:
    """A superseded SAFE-authored catalog version kept for reproducibility (``descriptors/archive``).

    Archived descriptors are never offered for new assessments; they let a historical assessment's pinned
    catalog be re-verified byte-for-byte against the package that shipped it."""
    base = resources.files("safe_framework.standards") / "descriptors" / "archive"
    for entry in sorted(base.iterdir(), key=lambda e: e.name):
        if entry.name.endswith(".yaml"):
            d = parse_descriptor(entry.read_text(encoding="utf-8"), name=entry.name)
            if d.catalog_id == catalog_id and d.version == version:
                return d
    raise NotFound(f"no archived descriptor for {catalog_id}@{version}", code="catalog_unknown")


def get_descriptor(catalog_id: str) -> CatalogDescriptor:
    descs = load_descriptors()
    if catalog_id not in descs:
        raise NotFound(f"no descriptor for catalog {catalog_id!r}", code="catalog_unknown")
    return descs[catalog_id]
