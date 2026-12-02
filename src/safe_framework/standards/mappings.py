"""Mapping store (standards-strategy §3, "Mappings").

Official mappings (from official mapping data) and SAFE-authored mappings are separate, versioned
sets that are never merged: every lookup returns each mapping with the set it came from, its
source and its review state, so reports can say exactly where a mapping originates.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal

from pydantic import Field, model_validator

from safe_framework.schemas.common import StrictModel, sha256_of
from safe_framework.standards.models import CATALOG_ID_RE, ITEM_ID_RE, NormalizedCatalog


class Mapping(StrictModel):
    from_id: str = Field(pattern=ITEM_ID_RE)
    to_id: str = Field(pattern=ITEM_ID_RE)
    relation: Literal["equivalent", "related", "narrower", "broader"] = "related"
    rationale: str = Field(default="", max_length=1000)


class MappingSet(StrictModel):
    mapping_set_id: str = Field(pattern=CATALOG_ID_RE)
    version: str = Field(min_length=1, max_length=32)
    source: Literal["official", "safe"]
    from_catalog: str = Field(pattern=CATALOG_ID_RE)
    from_version: str
    to_catalog: str = Field(pattern=CATALOG_ID_RE)
    to_version: str
    review_state: Literal["unreviewed", "reviewed"] = "unreviewed"
    provenance: str = Field(min_length=3, max_length=500)
    mappings: tuple[Mapping, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _rules(self) -> MappingSet:
        if self.source == "safe" and not all(m.rationale for m in self.mappings):
            raise ValueError("SAFE-authored mappings must each carry a rationale")
        pairs = [(m.from_id, m.to_id) for m in self.mappings]
        if len(pairs) != len(set(pairs)):
            raise ValueError("duplicate mapping pairs")
        return self

    def sha256(self) -> str:
        return sha256_of(self.model_dump(mode="json"))

    def validate_against(self, src: NormalizedCatalog, dst: NormalizedCatalog) -> None:
        """Every mapped id must exist in the pinned catalog versions it names."""
        if (src.catalog_id, src.version) != (self.from_catalog, self.from_version):
            raise ValueError("source catalog/version mismatch")
        if (dst.catalog_id, dst.version) != (self.to_catalog, self.to_version):
            raise ValueError("target catalog/version mismatch")
        src_ids = {i.id for i in src.items}
        dst_ids = {i.id for i in dst.items}
        missing = [m.from_id for m in self.mappings if m.from_id not in src_ids] + [
            m.to_id for m in self.mappings if m.to_id not in dst_ids
        ]
        if missing:
            raise ValueError(f"mappings reference ids absent from the catalogs: {sorted(set(missing))[:5]}")
        ambiguous = {i.id for c in (src, dst) for i in c.items if "ambiguous-id" in i.tags}
        used = sorted({m.from_id for m in self.mappings} | {m.to_id for m in self.mappings})
        hit = [i for i in used if i in ambiguous]
        if hit:
            raise ValueError(f"mappings use identifiers the official source makes ambiguous: {hit[:5]}")


@dataclass(frozen=True)
class ResolvedMapping:
    from_catalog: str
    from_id: str
    to_catalog: str
    to_id: str
    relation: str
    source: str
    review_state: str
    mapping_set: str
    mapping_set_version: str


def lookup(sets: Iterable[MappingSet], catalog_id: str, item_id: str) -> list[ResolvedMapping]:
    """All mappings from ``catalog_id:item_id``, each attributed to its set (never merged)."""
    out: list[ResolvedMapping] = []
    for s in sets:
        if s.from_catalog != catalog_id:
            continue
        for m in s.mappings:
            if m.from_id == item_id:
                out.append(
                    ResolvedMapping(
                        s.from_catalog,
                        m.from_id,
                        s.to_catalog,
                        m.to_id,
                        m.relation,
                        s.source,
                        s.review_state,
                        s.mapping_set_id,
                        s.version,
                    )
                )
    return sorted(out, key=lambda r: (r.source != "official", r.mapping_set, r.to_id))
