"""Catalog parsers: official artifact bytes → normalized catalog.

Parsers are strict: an unexpected structure is an import failure, never a best-effort guess, and
no parser invents or rewrites requirement text. Inputs are size-limited before parsing.
"""

from __future__ import annotations

import csv
import io
import json
import re
import zipfile
from collections.abc import Callable
from typing import Any
from xml.etree import ElementTree as ET

import yaml

from safe_framework.errors import ValidationFailed
from safe_framework.standards.models import (
    CatalogAuthority,
    CatalogDescriptor,
    CatalogItem,
    CatalogKind,
    NormalizedCatalog,
)

PARSER_VERSION = "2"  # 2: CWE groupings/views/usage/deprecation, WSTG, MASVS, SAFE-authored
MAX_ARTIFACT_BYTES = 64 * 1024 * 1024
MAX_XML_BYTES = 256 * 1024 * 1024

Parser = Callable[[CatalogDescriptor, bytes, str], NormalizedCatalog]


def _catalog(
    d: CatalogDescriptor, sha: str, items: list[CatalogItem], data: dict[str, Any] | None = None
) -> NormalizedCatalog:
    return NormalizedCatalog(
        catalog_id=d.catalog_id,
        version=d.version,
        status=d.status,
        kind=d.kind,
        title=d.title,
        licence=d.licence,
        attribution=d.attribution,
        source_url=d.source_url,
        original_sha256=sha,
        parser=d.parser,
        parser_version=PARSER_VERSION,
        synthetic=d.synthetic,
        authority=d.authority,
        source_revision=d.source_revision,
        items=tuple(items),
        data=data or {},
    )


def _text(data: bytes) -> str:
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValidationFailed("catalog artifact is not UTF-8 text") from exc


# --------------------------------------------------------------------------------- ASVS (CSV)

_ASVS_ID = re.compile(r"^V?(\d+)\.(\d+)\.(\d+)$")


def _norm_header(h: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", h.strip().lower()).strip("_")


def parse_asvs_csv(d: CatalogDescriptor, data: bytes, sha: str) -> NormalizedCatalog:
    """OWASP ASVS release CSV: one row per requirement with chapter/section context and level.

    Accepted level encodings: a single ``L``/``level`` column holding 1–3, or ``L1``/``L2``/``L3``
    marker columns (any non-empty cell marks the level).
    """
    reader = csv.DictReader(io.StringIO(_text(data)))
    if reader.fieldnames is None:
        raise ValidationFailed("ASVS CSV has no header")
    cols = {_norm_header(h): h for h in reader.fieldnames}
    req_col = next((cols[c] for c in ("req_id", "requirement_id", "id", "item") if c in cols), None)
    txt_col = next((cols[c] for c in ("req_description", "requirement", "description") if c in cols), None)
    if req_col is None or txt_col is None:
        raise ValidationFailed(f"ASVS CSV header not recognized: {sorted(cols)}")
    single = next((cols[c] for c in ("l", "level") if c in cols), None)
    multi = [cols[c] for c in ("l1", "l2", "l3") if c in cols]
    if single is None and len(multi) != 3:
        raise ValidationFailed("ASVS CSV has no recognizable level columns")
    chapter_id = cols.get("chapter_id")
    chapter_name = cols.get("chapter_name")
    section_id = cols.get("section_id")
    section_name = cols.get("section_name")
    items: list[CatalogItem] = []
    for row in reader:
        raw_id = (row.get(req_col) or "").strip()
        if not raw_id:
            continue
        m = _ASVS_ID.match(raw_id)
        if not m:
            raise ValidationFailed(f"unexpected ASVS requirement id {raw_id[:20]!r}")
        req_id = f"{m.group(1)}.{m.group(2)}.{m.group(3)}"
        if single is not None:
            lv = (row.get(single) or "").strip()
            if lv not in ("1", "2", "3"):
                raise ValidationFailed(f"requirement {req_id}: level {lv[:5]!r} is not 1–3")
            levels: tuple[int, ...] = (int(lv),)
        else:
            levels = tuple(i + 1 for i, c in enumerate(multi) if (row.get(c) or "").strip())
            if not levels:
                raise ValidationFailed(f"requirement {req_id} has no level")
        section_path = tuple(
            x
            for x in (
                (row.get(chapter_id) or "").strip() if chapter_id else "",
                (row.get(section_id) or "").strip() if section_id else "",
            )
            if x
        ) or (f"V{m.group(1)}", f"V{m.group(1)}.{m.group(2)}")
        title = " / ".join(
            x
            for x in (
                (row.get(chapter_name) or "").strip() if chapter_name else "",
                (row.get(section_name) or "").strip() if section_name else "",
            )
            if x
        )
        text = (row.get(txt_col) or "").strip()
        if not text:
            raise ValidationFailed(f"requirement {req_id} has no text")
        items.append(
            CatalogItem(
                id=req_id,
                title=title,
                text=text,
                section_path=section_path,
                levels=levels,
                parent_id=f"{m.group(1)}.{m.group(2)}",
            )
        )
    if not items:
        raise ValidationFailed("ASVS CSV contains no requirements")
    return _catalog(d, sha, items)


# ---------------------------------------------------------------------------------- CWE (XML)


def _parse_xml(data: bytes) -> ET.Element:
    if len(data) > MAX_XML_BYTES:
        raise ValidationFailed("XML artifact too large")
    head = data[:4096].lower()
    if b"<!doctype" in head or b"<!entity" in data.lower():
        # No DTDs or entity declarations: prevents entity expansion and external entity tricks.
        raise ValidationFailed("XML artifacts with DTDs or entity declarations are refused")
    try:
        return ET.fromstring(data)  # noqa: S314 - DTD/entities refused above; expat does not fetch URLs
    except ET.ParseError as exc:
        raise ValidationFailed("catalog XML is not well formed") from exc


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


_CWE_REF = re.compile(r"\bCWE-(\d{1,6})\b")
#: Entry element -> (kind tag, element holding the official summary text).
_CWE_ENTRIES = {
    "Weakness": ("weakness", "Description"),
    "Grouping": ("grouping", "Summary"),  # CWE >= 5.0 (formerly "Category")
    "Category": ("category", "Summary"),  # CWE 4.x
    "View": ("view", "Objective"),
}


def _unzip_single_xml(data: bytes, what: str) -> bytes:
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        members = [i for i in z.infolist() if not i.is_dir()]
        if len(members) != 1 or not members[0].filename.endswith(".xml"):
            raise ValidationFailed(f"{what} ZIP must contain exactly one XML file")
        if members[0].file_size > MAX_XML_BYTES:
            raise ValidationFailed(f"{what} XML too large")
        return z.read(members[0])


def _flat(el: ET.Element | None) -> str:
    return " ".join("".join(el.itertext()).split()) if el is not None else ""


def parse_cwe_xml(d: CatalogDescriptor, data: bytes, sha: str) -> NormalizedCatalog:
    """MITRE CWE list XML (``Weakness_Catalog``), plain or as a single-member ZIP.

    Every entry becomes an item tagged with its kind (``weakness``, ``grouping``/``category``,
    ``view``) so classifications can be restricted to weaknesses. The official ``Mapping_Notes``
    usage (Allowed, Allowed-with-Review, Discouraged, Prohibited) and status are recorded. For a
    deprecated entry, the CWE ids cited by MITRE's own deprecation text are recorded as
    ``refs["deprecation_references"]``; SAFE adds no replacement of its own.
    """
    if d.artifact_format == "xml-zip":
        data = _unzip_single_xml(data, "CWE")
    root = _parse_xml(data)
    if _local(root.tag) != "Weakness_Catalog":
        raise ValidationFailed("not a CWE Weakness_Catalog document")
    version = root.attrib.get("Version", "")
    if version != d.version:
        raise ValidationFailed(f"CWE document version {version!r} differs from descriptor {d.version!r}")
    items: list[CatalogItem] = []
    for container in root:
        for el in container:
            entry = _CWE_ENTRIES.get(_local(el.tag))
            if entry is None:
                continue
            kind, text_tag = entry
            wid = el.attrib.get("ID", "")
            if not wid.isdigit():
                raise ValidationFailed(f"CWE {kind} without numeric ID")
            text = _flat(next((c for c in el if _local(c.tag) == text_tag), None))
            if len(text) > 20_000:
                raise ValidationFailed(f"CWE-{wid}: official text exceeds the catalog item limit")
            parent = None
            for rel in el.iter():
                if (
                    _local(rel.tag) == "Related_Weakness"
                    and rel.attrib.get("Nature") == "ChildOf"
                    and rel.attrib.get("View_ID") == "1000"
                    and rel.attrib.get("Ordinal", "Primary") == "Primary"
                ):
                    parent = f"CWE-{rel.attrib.get('CWE_ID')}"
                    break
            refs: dict[str, tuple[str, ...]] = {}
            usage = next((_flat(u) for u in el.iter() if _local(u.tag) == "Usage"), "")
            if usage:
                refs["usage"] = (usage,)
            status = el.attrib.get("Status", "")
            if status == "Deprecated":
                cited = [f"CWE-{n}" for n in _CWE_REF.findall(text) if n != wid]
                refs["deprecation_references"] = tuple(dict.fromkeys(cited))
            sub = el.attrib.get("Abstraction") or el.attrib.get("Type") or ""
            items.append(
                CatalogItem(
                    id=f"CWE-{wid}",
                    title=el.attrib.get("Name", ""),
                    text=text,
                    tags=tuple(x for x in (kind, sub.lower()) if x),
                    status=status,
                    parent_id=parent,
                    refs=refs,
                )
            )
    if not any("weakness" in i.tags for i in items):
        raise ValidationFailed("CWE document contains no weaknesses")
    return _catalog(d, sha, items, data={"cwe_release": version, "cwe_date": root.attrib.get("Date", "")})


def parse_cwe_view(d: CatalogDescriptor, data: bytes, sha: str) -> NormalizedCatalog:
    """A CWE *view* (e.g. view 1435, the 2025 CWE Top 25): its member CWE ids.

    Membership only: if the official view carries no rank, SAFE records none (never inferred).
    """
    view_id = d.parser_options.get("view_id", "")
    if not view_id.isdigit():
        raise ValidationFailed("cwe_view parser requires parser_options.view_id")
    if data[:2] == b"PK":
        data = _unzip_single_xml(data, "CWE view")
    root = _parse_xml(data)
    release = d.parser_options.get("cwe_release")
    if release is not None and root.attrib.get("Version") != release:
        raise ValidationFailed(
            f"CWE view document is from CWE release {root.attrib.get('Version')!r}, descriptor expects {release!r}"
        )
    view = next((e for e in root.iter() if _local(e.tag) == "View" and e.attrib.get("ID") == view_id), None)
    if view is None:
        raise ValidationFailed(f"CWE view {view_id} not found in the artifact")
    titles = {
        e.attrib.get("ID", ""): e.attrib.get("Name", "")
        for e in root.iter()
        if _local(e.tag) in ("Weakness", "Category", "Grouping")
    }
    items: list[CatalogItem] = []
    for mem in view.iter():
        if _local(mem.tag) == "Has_Member" and mem.attrib.get("View_ID") == view_id:
            cid = mem.attrib.get("CWE_ID", "")
            if not cid.isdigit():
                raise ValidationFailed("CWE view member without numeric id")
            items.append(CatalogItem(id=f"CWE-{cid}", title=titles.get(cid, "")))
    if not items:
        raise ValidationFailed(f"CWE view {view_id} has no members")
    # Document order is kept for reproducibility only; it is NOT a rank and is never presented as one.
    return _catalog(d, sha, items, data={"ranked": False, "cwe_release": root.attrib.get("Version", "")})


_COMPONENT_MARK = re.compile(rb"^/\* SAFE component ([A-Za-z0-9._-]+) sha256=[0-9a-f]{64} \*/$", re.M)


def split_components(data: bytes) -> list[tuple[str, bytes]]:
    marks = list(_COMPONENT_MARK.finditer(data))
    if not marks:
        return [("artifact", data)]
    out = []
    for i, m in enumerate(marks):
        end = marks[i + 1].start() if i + 1 < len(marks) else len(data)
        out.append((m.group(1).decode(), data[m.end() + 1 : end]))
    return out


def parse_markdown_categories(d: CatalogDescriptor, data: bytes, sha: str) -> NormalizedCatalog:
    """Category lists published as one Markdown file per category (OWASP Top 10, API Top 10).

    The id and title come from each file's first level-1 heading, matched against the
    descriptor's ``parser_options.heading_pattern`` (named groups ``id`` and ``title``).
    """
    pattern = d.parser_options.get("heading_pattern")
    if not pattern:
        raise ValidationFailed("markdown_categories parser requires parser_options.heading_pattern")
    rx = re.compile(pattern)
    items: list[CatalogItem] = []
    for name, body in split_components(data):
        heading = next(
            (ln[2:].strip() for ln in _text(body).splitlines() if ln.startswith("# ")),
            None,
        )
        if heading is None:
            raise ValidationFailed(f"{name}: no level-1 heading")
        m = rx.match(heading)
        if m is None:
            raise ValidationFailed(f"{name}: heading does not match the descriptor pattern")
        items.append(CatalogItem(id=m.group("id"), title=m.group("title").strip()))
    return _catalog(d, sha, items)


# --------------------------------------------------------------------- CVSS v4.0 reference tables

_JS_ASSIGN = re.compile(r"(?:const|let|var)?\s*([A-Za-z_$][\w$]*)\s*=\s*\{", re.M)
_TABLE_NAMES = {
    "lookup": ("cvssLookup_global", "lookup"),
    "max_composed": ("maxComposed",),
    "max_severity": ("maxSeverity",),
}


def _js_object_at(text: str, start: int) -> str:
    depth, i, in_str, quote = 0, start, False, ""
    while i < len(text):
        ch = text[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                in_str = False
        elif ch in "\"'":
            in_str, quote = True, ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start : i + 1]
        i += 1
    raise ValidationFailed("unterminated object literal in CVSS tables")


def js_literal_to_json(obj: str) -> Any:
    """Convert a JS object literal of plain data (strings, numbers, arrays, objects) to Python."""
    s = re.sub(r"//[^\n]*", "", obj)
    s = re.sub(r"/\*.*?\*/", "", s, flags=re.S)
    s = s.replace("'", '"')
    s = re.sub(r"([{,]\s*)([A-Za-z_$][\w$]*)\s*:", r'\1"\2":', s)
    s = re.sub(r"([{,]\s*)(\d+)\s*:", r'\1"\2":', s)
    s = re.sub(r",\s*([}\]])", r"\1", s)
    try:
        return json.loads(s)
    except json.JSONDecodeError as exc:
        raise ValidationFailed("CVSS table literal is not plain data") from exc


def parse_cvss4_tables(d: CatalogDescriptor, data: bytes, sha: str) -> NormalizedCatalog:
    """FIRST CVSS v4.0 calculator data: a JSON bundle, or JS sources defining the three tables."""
    tables: dict[str, Any] = {}
    if d.artifact_format == "json":
        loaded = json.loads(_text(data))
        tables = {k: loaded[k] for k in ("lookup", "max_composed", "max_severity") if k in loaded}
    else:
        if data[:2] == b"PK":
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                text = "\n".join(
                    _text(z.read(i)) for i in z.infolist() if i.filename.endswith(".js") and i.file_size < 4_000_000
                )
        else:
            text = _text(data)
        for m in _JS_ASSIGN.finditer(text):
            for key, names in _TABLE_NAMES.items():
                if m.group(1) in names and key not in tables:
                    tables[key] = js_literal_to_json(_js_object_at(text, m.end() - 1))
    missing = {"lookup", "max_composed", "max_severity"} - set(tables)
    if missing:
        raise ValidationFailed(f"CVSS tables missing: {sorted(missing)}")
    from safe_framework.standards.cvss4 import CvssTables  # local import: avoid a cycle

    CvssTables.from_catalog_data(tables, source=f"{d.catalog_id}@{d.version}", synthetic=d.synthetic)
    items = [CatalogItem(id=k, title="macrovector") for k in sorted(tables["lookup"])]
    return _catalog(d, sha, items, data=tables)


# ------------------------------------------------------------------- WSTG checklist (JSON)


def parse_wstg_checklist(d: CatalogDescriptor, data: bytes, sha: str) -> NormalizedCatalog:
    """OWASP WSTG ``checklist/checklist.json``: categories with test ids, names and objectives.

    The official v4.2 file reuses one id for two different tests (``WSTG-INPV-13``). SAFE never
    invents identifiers: such an id becomes one item tagged ``ambiguous-id`` listing every official
    name and reference, so a mapping to it is visibly ambiguous.
    """
    loaded = json.loads(_text(data))
    cats = loaded.get("categories") if isinstance(loaded, dict) else None
    if not isinstance(cats, dict) or not cats:
        raise ValidationFailed("WSTG checklist has no categories")
    items: list[CatalogItem] = []
    tests: dict[str, list[dict[str, Any]]] = {}
    parents: dict[str, str] = {}
    for name, cat in cats.items():
        cid = cat.get("id") if isinstance(cat, dict) else None
        if not isinstance(cid, str) or not isinstance(cat.get("tests"), list):
            raise ValidationFailed("unexpected WSTG category structure")
        items.append(CatalogItem(id=cid, title=str(name), tags=("category",)))
        for t in cat["tests"]:
            if not isinstance(t, dict) or not isinstance(t.get("id"), str) or not isinstance(t.get("name"), str):
                raise ValidationFailed("unexpected WSTG test structure")
            tests.setdefault(t["id"], []).append(t)
            parents[t["id"]] = cid
    for tid, group in tests.items():
        names = tuple(str(t["name"]) for t in group)
        refs = {
            "reference": tuple(str(t.get("reference", "")) for t in group),
            "objectives": tuple(str(o) for t in group for o in t.get("objectives", [])),
        }
        ambiguous = len(group) > 1
        if ambiguous:
            refs["names"] = names
        items.append(
            CatalogItem(
                id=tid,
                title="" if ambiguous else names[0],
                tags=("test", "ambiguous-id") if ambiguous else ("test",),
                status="ambiguous-in-source" if ambiguous else "",
                parent_id=parents[tid],
                refs=refs,
            )
        )
    return _catalog(d, sha, items, data={"ambiguous_ids": sorted(t for t, g in tests.items() if len(g) > 1)})


# ------------------------------------------------------------------------- YAML (safe subset)


def _safe_yaml(data: bytes) -> Any:
    """``yaml.safe_load`` with aliases refused (no alias-expansion bombs) on size-limited input."""
    text = _text(data)
    try:
        for event in yaml.parse(text):
            if isinstance(event, yaml.AliasEvent):
                raise ValidationFailed("YAML aliases are refused in catalog artifacts")
        return yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ValidationFailed("catalog YAML is not well formed") from exc


def parse_masvs_yaml(d: CatalogDescriptor, data: bytes, sha: str) -> NormalizedCatalog:
    """OWASP MASVS release ``OWASP_MASVS.yaml``: groups and their controls (no levels in v2)."""
    loaded = _safe_yaml(data)
    meta = loaded.get("metadata") if isinstance(loaded, dict) else None
    if not isinstance(meta, dict) or str(meta.get("version", "")).lstrip("v") != d.version:
        raise ValidationFailed("MASVS document version differs from the descriptor")
    items: list[CatalogItem] = []
    for g in loaded.get("groups") or []:
        if not isinstance(g, dict) or not isinstance(g.get("id"), str) or not isinstance(g.get("controls"), list):
            raise ValidationFailed("unexpected MASVS group structure")
        items.append(CatalogItem(id=g["id"], title=str(g.get("title", "")), tags=("group",)))
        for c in g["controls"]:
            if not isinstance(c, dict) or not isinstance(c.get("id"), str) or not str(c.get("statement", "")).strip():
                raise ValidationFailed("unexpected MASVS control structure")
            items.append(
                CatalogItem(
                    id=c["id"],
                    title=str(g.get("title", "")),
                    text=str(c["statement"]).strip(),
                    section_path=(g["id"],),
                    tags=("control",),
                    parent_id=g["id"],
                )
            )
    if not any(i.text for i in items):
        raise ValidationFailed("MASVS document contains no controls")
    return _catalog(d, sha, items)


def parse_safe_controls_yaml(d: CatalogDescriptor, data: bytes, sha: str) -> NormalizedCatalog:
    """SAFE-authored control baselines (``standards/authored/*.yaml``); never official text."""
    if d.authority is not CatalogAuthority.SAFE_AUTHORED:
        raise ValidationFailed("the SAFE controls parser only accepts SAFE-authored catalogs")
    loaded = _safe_yaml(data)
    if (
        not isinstance(loaded, dict)
        or loaded.get("catalog_id") != d.catalog_id
        or str(loaded.get("version")) != d.version
    ):
        raise ValidationFailed("SAFE-authored catalog id/version differ from the descriptor")
    items: list[CatalogItem] = []
    for sec in loaded.get("sections") or []:
        items.append(CatalogItem(id=sec["id"], title=str(sec["title"]), tags=("section",)))
        for c in sec.get("controls") or []:
            method = str(c.get("verification", ""))
            if method not in ("static", "configuration", "dynamic", "manual"):
                raise ValidationFailed(f"{c.get('id')}: unknown verification method")
            refs = {k: tuple(str(x) for x in v) for k, v in (c.get("refs") or {}).items()}
            for key in ("applies_when", "procedure", "evidence"):
                value = str(c.get(key, "")).strip()
                if len(value) < 5:
                    raise ValidationFailed(f"{c.get('id')}: missing {key}")
                refs[key] = (value,)
            check = c.get("check")
            if check is not None:
                if not isinstance(check, dict) or check.get("scope") not in ("full", "partial") or not check.get("id"):
                    raise ValidationFailed(f"{c.get('id')}: check needs an id and a scope of full or partial")
                refs["check"] = (str(check["id"]),)
                refs["check_scope"] = (str(check["scope"]),)
            items.append(
                CatalogItem(
                    id=c["id"],
                    title=str(c["title"]),
                    text=str(c["statement"]).strip(),
                    section_path=(sec["id"],),
                    levels=(int(c["level"]),),
                    tags=(method, *[str(t) for t in c.get("tags", [])]),
                    parent_id=sec["id"],
                    refs=refs,
                )
            )
    if not any(i.text for i in items):
        raise ValidationFailed("SAFE-authored catalog contains no controls")
    return _catalog(d, sha, items)


# --------------------------------------------------------------------- synthetic (tests only)


def parse_synthetic_json(d: CatalogDescriptor, data: bytes, sha: str) -> NormalizedCatalog:
    if not d.synthetic:
        raise ValidationFailed("the synthetic parser only accepts synthetic catalogs")
    loaded = json.loads(_text(data))
    items = [CatalogItem.model_validate(i) for i in loaded.get("items", [])]
    return _catalog(d, sha, items, data=loaded.get("data") or {})


PARSERS: dict[str, Parser] = {
    "asvs_csv": parse_asvs_csv,
    "cwe_xml": parse_cwe_xml,
    "cvss4_tables": parse_cvss4_tables,
    "cwe_view": parse_cwe_view,
    "markdown_categories": parse_markdown_categories,
    "wstg_checklist": parse_wstg_checklist,
    "masvs_yaml": parse_masvs_yaml,
    "safe_controls_yaml": parse_safe_controls_yaml,
    "synthetic_json": parse_synthetic_json,
}


def parse(d: CatalogDescriptor, data: bytes, sha: str) -> NormalizedCatalog:
    if len(data) > MAX_ARTIFACT_BYTES:
        raise ValidationFailed("catalog artifact exceeds the size limit")
    parser = PARSERS.get(d.parser)
    if parser is None:
        raise ValidationFailed(f"no parser {d.parser!r} in this build")
    catalog = parser(d, data, sha)
    if d.kind is CatalogKind.SCORING_TABLES and not catalog.data:
        raise ValidationFailed("scoring-table catalogs carry their tables")
    if d.expected_item_count is not None and len(catalog.items) != d.expected_item_count:
        raise ValidationFailed(
            f"{d.catalog_id} {d.version}: parsed {len(catalog.items)} items, descriptor expects "
            f"{d.expected_item_count} (the source's count)"
        )
    return catalog
