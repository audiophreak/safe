"""Standards-grounded requirement mapping (M8, ADR-0046).

A finding's mapping to requirements of a standard is decided from the standard's own text, not from a model's
recollection of identifiers:

1. **Retrieval (deterministic).** Candidate requirements come from the pinned official catalog, ranked by lexical
   relevance (BM25) of their text and section titles to the finding: its title, description, category and the pinned
   CWE catalog's name and description of each claimed CWE. Identifiers the reviewer proposed are added when they exist
   in the catalog, as candidates like any other.
2. **Selection (model).** The challenge model receives the candidates with their authoritative text. It selects only
   from them, cites a verbatim phrase of the requirement text the weakness violates, and explains the relation; or it
   answers ``not_applicable`` or ``unresolved``.
3. **Validation (deterministic).** Every selection is checked here:
   - the identifier is canonicalized for the catalog;
   - it exists in the pinned catalog version;
   - it was among the candidates supplied for that finding;
   - the cited phrase occurs in the requirement text.

   A selection that fails is recorded as unsupported, never mapped.

Nothing here is specific to ASVS except the identifier forms in :data:`ID_FORMS`. Any pinned requirements catalog
whose items carry text can be used. Catalog membership alone never establishes a mapping: a mapping needs the model's
cited relation and the deterministic checks.
"""

from __future__ import annotations

import html
import math
import re
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

from safe_framework.standards.models import CatalogItem, NormalizedCatalog

#: retrieval parameters, fixed before any evaluation (docs/m8-asvs-mapping-evaluation-plan.md); never tuned per set
RETRIEVED_CANDIDATES = 8
MAX_CANDIDATES = 10
MAX_MAPPED = 3
MIN_QUOTE_CHARS = 12
BM25_K1 = 1.2
BM25_B = 0.75
#: statuses of a grounded mapping (ADR-0046)
MAPPED, NOT_APPLICABLE, UNRESOLVED, UNSUPPORTED = "mapped", "not_applicable", "unresolved", "unsupported"

_STOP = frozenset(
    re.findall(
        r"[a-z]+",
        """a about above after again against all also an and any are as at be because been before being below between
    both but by can could did do does doing down during each either else ensure ensures few for from further had has
    have having here how if in into is it its itself just may might more most must no nor not now of off on once only
    or other otherwise our out over own same shall should so some such than that the their them then there these they
    this those through to too under until up upon use used uses using very verify was we were what when where whether
    which while who whom why will with within without would you your""",
    )
)
_WORD = re.compile(r"[a-z0-9]+")


def _asvs_id(raw: str) -> str | None:
    s = raw.strip()
    s = re.sub(r"^(?:owasp[-_ ]?)?asvs[-_ :]*", "", s, flags=re.IGNORECASE)
    s = re.sub(r"^v?5\.0(?:\.0)?[-_:]", "", s, flags=re.IGNORECASE)  # version-qualified forms (v5.0.0-1.2.3)
    m = re.fullmatch(r"[vV]?(\d{1,2})\.(\d{1,2})\.(\d{1,2})", s)
    return f"{int(m.group(1))}.{int(m.group(2))}.{int(m.group(3))}" if m else None


#: catalog id -> (canonical form of a raw identifier or None, display form of a canonical identifier)
ID_FORMS: dict[str, tuple[Callable[[str], str | None], Callable[[str], str]]] = {
    "owasp-asvs": (_asvs_id, lambda i: f"V{i}"),
}


def canonical_id(catalog: NormalizedCatalog, raw: str) -> str | None:
    """The catalog's own identifier for ``raw`` when it exists in this catalog version, else None."""
    canon, _display = ID_FORMS.get(catalog.catalog_id, (lambda r: r.strip(), lambda i: i))
    cid = canon(raw)
    if cid is None:
        return None
    return cid if any(i.id == cid for i in catalog.items) else None


def display_id(catalog: NormalizedCatalog, cid: str) -> str:
    form = ID_FORMS.get(catalog.catalog_id)
    return form[1](cid) if form else cid


def tokens(text: str) -> list[str]:
    """Lower-case word tokens without stop words, with a light deterministic suffix stemmer."""
    out = []
    for word in _WORD.findall(text.lower()):
        if len(word) < 3 or word in _STOP:
            continue
        w = word
        for suf, rep in (
            ("ations", "ate"),
            ("ation", "ate"),
            ("ings", ""),
            ("ing", ""),
            ("ies", "y"),
            ("es", ""),
            ("ed", ""),
            ("s", ""),
        ):
            if w.endswith(suf) and len(w) - len(suf) >= 4:
                w = w[: -len(suf)] + rep
                break
        out.append(w)
    return out


def norm_text(text: str) -> str:
    return " ".join(re.sub(r"[^a-z0-9]+", " ", text.lower()).split())


@dataclass(frozen=True)
class Candidate:
    catalog_id: str
    version: str
    id: str  # the catalog's canonical identifier
    display_id: str  # the form shown to the model and in reports (ASVS: V1.2.3)
    section: str
    text: str
    levels: tuple[int, ...]
    score: float
    source: str  # "retrieval" | "reviewer_proposed"

    def public(self) -> dict[str, Any]:
        return {
            "catalog": f"{self.catalog_id} {self.version}",
            "id": self.display_id,
            "section": self.section,
            "levels": list(self.levels),
            "text": self.text,
        }

    def record(self) -> dict[str, Any]:
        return {"id": self.display_id, "source": self.source, "score": round(self.score, 4)}


class RequirementIndex:
    """BM25 index over a requirements catalog's items that carry text."""

    def __init__(self, catalog: NormalizedCatalog) -> None:
        self.catalog = catalog
        self.items: list[CatalogItem] = [i for i in catalog.items if i.text]
        self.docs = [Counter(tokens(f"{i.title} {i.text}")) for i in self.items]
        self.lengths = [sum(d.values()) for d in self.docs]
        self.avg = (sum(self.lengths) / len(self.lengths)) if self.lengths else 1.0
        df: Counter[str] = Counter()
        for d in self.docs:
            df.update(d.keys())
        n = len(self.docs)
        self.idf = {t: math.log(1 + (n - c + 0.5) / (c + 0.5)) for t, c in df.items()}

    def search(self, query: Iterable[str], k: int) -> list[tuple[CatalogItem, float]]:
        q = Counter(query)
        scored = []
        for idx, (item, d, dl) in enumerate(zip(self.items, self.docs, self.lengths, strict=True)):
            s = 0.0
            for t, qf in q.items():
                f = d.get(t)
                if not f:
                    continue
                s += qf * self.idf[t] * f * (BM25_K1 + 1) / (f + BM25_K1 * (1 - BM25_B + BM25_B * dl / self.avg))
            if s > 0:
                scored.append((-s, idx, item))
        scored.sort(key=lambda x: (x[0], x[1]))  # deterministic: score, then catalog order
        return [(item, -neg) for neg, _i, item in scored[:k]]


def finding_query(
    *, title: str, description: str, category: str, cwes: Iterable[str], cwe_catalog: NormalizedCatalog | None
) -> list[str]:
    """Query tokens for a finding: its own words plus the pinned CWE catalog's name and description of each CWE."""
    parts = [title, description[:2000], category.replace("_", " ")]
    if cwe_catalog is not None:
        by_id = {i.id: i for i in cwe_catalog.items}
        for c in cwes:
            item = by_id.get(c)
            if item is not None:
                parts += [item.title, item.text[:1500]]
    return tokens(" ".join(parts))


def candidates(
    index: RequirementIndex, query: list[str], proposed: Iterable[str] = (), *, k: int = RETRIEVED_CANDIDATES
) -> list[Candidate]:
    cat = index.catalog

    def cand(item: CatalogItem, score: float, source: str) -> Candidate:
        return Candidate(
            cat.catalog_id,
            cat.version,
            item.id,
            display_id(cat, item.id),
            item.title,
            item.text,
            item.levels,
            score,
            source,
        )

    out = [cand(item, s, "retrieval") for item, s in index.search(query, k)]
    have = {c.id for c in out}
    by_id = {i.id: i for i in index.items}
    for raw in proposed:
        cid = canonical_id(cat, raw)
        if cid is not None and cid not in have and cid in by_id and len(out) < MAX_CANDIDATES:
            out.append(cand(by_id[cid], 0.0, "reviewer_proposed"))
            have.add(cid)
    return out


def validate_selection(
    status: str,
    selections: list[dict[str, str]],
    offered: list[dict[str, Any]],
    catalog: NormalizedCatalog | None,
) -> dict[str, Any]:
    """SAFE's deterministic decision on a model's mapping answer for one finding.

    ``offered`` are the candidates' public records as sent with the request. Returns the final status, the mapped
    requirements and the rejected selections with reasons.
    """
    offered_ids = {str(c["id"]): c for c in offered}
    mapped: list[dict[str, Any]] = []
    rejected: list[dict[str, str]] = []
    if status == MAPPED:
        for sel in selections[: MAX_MAPPED + 5]:
            raw = str(sel.get("id", ""))[:64]
            if catalog is None:
                rejected.append({"id": raw, "reason": "no requirements catalog is pinned"})
                continue
            cid = canonical_id(catalog, raw)
            if cid is None:
                rejected.append({"id": raw, "reason": f"not an identifier of {catalog.catalog_id} {catalog.version}"})
                continue
            shown = display_id(catalog, cid)
            if shown not in offered_ids:
                rejected.append({"id": raw, "reason": "not among the candidates SAFE supplied for this finding"})
                continue
            quote = norm_text(html.unescape(str(sel.get("requirement_quote", ""))))  # "&lt;b&gt;" quoted back
            text = str(offered_ids[shown]["text"])
            sent = {norm_text(text), norm_text(text.replace("<", "&lt;"))}  # as stored, and as escaped in the request
            if len(quote) < MIN_QUOTE_CHARS or not any(quote in t for t in sent):
                rejected.append({"id": raw, "reason": "the cited phrase is not in the requirement text"})
                continue
            if any(m["id"] == shown for m in mapped):
                continue
            if len(mapped) >= MAX_MAPPED:
                rejected.append({"id": raw, "reason": f"more than {MAX_MAPPED} requirements"})
                continue
            mapped.append(
                {
                    "id": shown,
                    "catalog": f"{catalog.catalog_id} {catalog.version}",
                    "requirement_quote": str(sel.get("requirement_quote", ""))[:300],
                    "relation": str(sel.get("relation", ""))[:1000],
                }
            )
        final = MAPPED if mapped else UNSUPPORTED
    elif status in (NOT_APPLICABLE, UNRESOLVED):
        final = status
        rejected += [{"id": str(s.get("id", ""))[:64], "reason": f"listed with status {status}"} for s in selections]
    else:
        final = UNRESOLVED
    return {"status": final, "mapped": mapped, "rejected": rejected}
