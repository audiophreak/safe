"""Validated CWE classifications against a pinned MITRE CWE catalog (STD-01, standards-strategy §2.2).

A finding's CWE is accepted only when it names a *weakness* that exists in the pinned catalog
version. Groupings (formerly categories) and views are organisational and are refused for
classification, exactly as MITRE's own mapping guidance prohibits. Deprecated entries are refused,
and the CWE ids cited by MITRE's official deprecation text are returned as guidance — SAFE never
chooses a replacement itself. MITRE's ``Mapping_Notes`` usage is carried through:

* ``Allowed`` → accepted;
* ``Allowed-with-Review`` → accepted with a review note;
* ``Discouraged`` → accepted only with a warning that a more specific weakness should be sought;
* ``Prohibited`` → refused.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum

from safe_framework.standards.models import CatalogKind, NormalizedCatalog

_ID = re.compile(r"^CWE-([1-9][0-9]{0,5})$")


class CweVerdict(StrEnum):
    ACCEPTED = "accepted"
    ACCEPTED_WITH_REVIEW = "accepted_with_review"
    DISCOURAGED = "discouraged"
    REFUSED = "refused"


@dataclass(frozen=True)
class CweCheck:
    cwe_id: str
    verdict: CweVerdict
    reason: str
    catalog: str  # versioned catalog identity, e.g. "mitre-cwe@5.0"
    entry_kind: str | None = None
    status: str | None = None
    usage: str | None = None
    #: Ids cited by MITRE's deprecation text; guidance only, never applied automatically.
    deprecation_references: tuple[str, ...] = ()

    @property
    def usable(self) -> bool:
        return self.verdict is not CweVerdict.REFUSED


def check_classification(catalog: NormalizedCatalog, cwe_id: str) -> CweCheck:
    if catalog.kind is not CatalogKind.WEAKNESSES:
        raise ValueError(f"{catalog.catalog_id} is not a CWE weakness catalog")
    where = f"{catalog.catalog_id}@{catalog.version}"
    if not _ID.match(cwe_id):
        return CweCheck(cwe_id, CweVerdict.REFUSED, "not a CWE identifier (expected CWE-<number>)", where)
    item = catalog.item(cwe_id)
    if item is None:
        return CweCheck(cwe_id, CweVerdict.REFUSED, f"{cwe_id} does not exist in {where}", where)
    kind = next((t for t in item.tags if t in ("weakness", "grouping", "category", "view")), None)
    usage = (item.refs.get("usage") or (None,))[0]
    deprecated = item.status == "Deprecated"

    def result(verdict: CweVerdict, reason: str) -> CweCheck:
        return CweCheck(
            cwe_id,
            verdict,
            reason,
            where,
            entry_kind=kind,
            status=item.status or None,
            usage=usage,
            deprecation_references=item.refs.get("deprecation_references", ()),
        )

    if deprecated:
        refs = item.refs.get("deprecation_references", ())
        hint = f"; MITRE's deprecation text cites {', '.join(refs)}" if refs else "; MITRE's text names no successor"
        return result(CweVerdict.REFUSED, f"{cwe_id} is deprecated{hint}")
    if kind != "weakness":
        return result(
            CweVerdict.REFUSED, f"{cwe_id} is a {kind or 'non-weakness entry'}; classifications must name a weakness"
        )
    if usage == "Prohibited":
        return result(CweVerdict.REFUSED, "MITRE mapping guidance: Prohibited")
    if usage == "Discouraged":
        return result(CweVerdict.DISCOURAGED, "MITRE mapping guidance: Discouraged; prefer a more specific weakness")
    if usage == "Allowed-with-Review":
        return result(CweVerdict.ACCEPTED_WITH_REVIEW, "MITRE mapping guidance: Allowed-with-Review")
    return result(CweVerdict.ACCEPTED, f"weakness in {where}")
