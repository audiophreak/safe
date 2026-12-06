"""Renderers for the canonical report document: JSON, SARIF 2.1.0, Markdown, HTML and CSV (M7).

Everything in a report that came from a target, a tool, a model or an operator is hostile data:

* **HTML**: every value is HTML-escaped; the page has no scripts, no external resources, no forms and no
  event handlers; a ``Content-Security-Policy`` meta tag allows only its own hashed stylesheet.
* **Markdown**: every value is escaped (Markdown punctuation and ``& < >``), newlines are flattened, raw HTML is
  never emitted, and links/images cannot be formed from data.
* **CSV**: cells that a spreadsheet would treat as a formula (leading ``= + - @``, tab, carriage return, or
  those after leading whitespace) are prefixed with an apostrophe; quoting is done by :mod:`csv`.
* **SARIF**: values are JSON-encoded; file paths become percent-encoded relative URIs under ``SRCROOT``.

PDF is not produced: it would need a substantial new dependency (docs/reporting.md).
"""

from __future__ import annotations

import base64
import csv
import hashlib
import html
import io
import json
import re
from typing import Any
from urllib.parse import quote

from safe_framework.reporting.build import CATEGORY_LABELS, CLASS_LABELS

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
KIND = {
    "runtime_confirmed": "fail",
    "source_confirmed": "fail",
    "source_supported": "review",
    "model_corroborated": "review",
    "suspected": "review",
    "refuted": "notApplicable",
}
FORMATS = ("json", "sarif", "md", "html", "csv")
EXTENSIONS = {
    "json": "report.json",
    "sarif": "report.sarif",
    "md": "report.md",
    "html": "report.html",
    "csv": "findings.csv",
}


# ------------------------------------------------------------------------------------------------ JSON
def to_json(doc: dict[str, Any]) -> str:
    return json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=False, default=str) + "\n"


# ------------------------------------------------------------------------------------------------ SARIF
def _rule_id(f: dict[str, Any]) -> str:
    base = f["rules"][0] if f.get("rules") else f.get("discipline") or "finding"
    rid = f"{f['source']}/{base}"
    return re.sub(r"[^A-Za-z0-9._/:-]", "_", rid)[:200]


def to_sarif(doc: dict[str, Any]) -> str:
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for f in doc["findings"]:
        rid = _rule_id(f)
        if rid not in rules:
            rules[rid] = {
                "id": rid,
                "shortDescription": {"text": f["title"][:1000] or rid},
                "properties": {"tags": sorted({str(c) for c in f.get("cwe", [])} | {f["source"]})},
            }
        loc: dict[str, Any]
        if f.get("path"):
            phys: dict[str, Any] = {"artifactLocation": {"uri": quote(str(f["path"])), "uriBaseId": "SRCROOT"}}
            if f.get("start_line"):
                region = {"startLine": int(f["start_line"])}
                if f.get("end_line") and int(f["end_line"]) >= int(f["start_line"]):
                    region["endLine"] = int(f["end_line"])
                phys["region"] = region
            loc = {"physicalLocation": phys}
        else:
            loc = {"logicalLocations": [{"name": str(f.get("location") or f["ref"])[:500], "kind": "resource"}]}
        result: dict[str, Any] = {
            "ruleId": rid,
            "ruleIndex": list(rules).index(rid),
            "kind": KIND[f["confirmation_class"]],
            "level": LEVEL[f["severity"]] if KIND[f["confirmation_class"]] in ("fail", "review") else "none",
            "message": {"text": f"{f['title']} [{CLASS_LABELS[f['confirmation_class']]}]"[:4000]},
            "locations": [loc],
            "partialFingerprints": {"safeRef/v1": f["ref"]},
            "properties": {
                "safeRef": f["ref"],
                "source": f["source"],
                "severity": f["severity"],
                "confirmationClass": f["confirmation_class"],
                "category": f["category"],
                "disposition": f["disposition"],
                "validationState": f.get("validation_state"),
                "awaitingValidation": f["awaiting_validation"],
                "productionApplicability": f.get("production_applicability"),
                "cwe": f.get("cwe", []),
                "cve": f.get("cve", []),
                "cvss": f.get("cvss"),
                "evidenceIds": f.get("evidence_ids", []),
                "tags": sorted({str(c) for c in f.get("cwe", [])}),
            },
        }
        if f["disposition"] == "false_positive":
            result["suppressions"] = [
                {"kind": "external", "status": "accepted", "justification": "operator: false positive"}
            ]
        results.append(result)
    a = doc["assessment"]
    sarif = {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SAFE",
                        "fullName": "SAFE — Security Assessment Framework for Everyone",
                        "version": doc["generator"]["version"],
                        "informationUri": "https://github.com/audiophreak/safe",
                        "rules": list(rules.values()),
                    }
                },
                "automationDetails": {"id": f"safe/{a['id']}/"},
                "originalUriBaseIds": {"SRCROOT": {"description": {"text": "root of the assessed snapshot"}}},
                "invocations": [
                    {
                        "executionSuccessful": a["state"] in ("COMPLETED", "COMPLETED_WITH_LIMITATIONS"),
                        "properties": {"assessmentState": a["state"], "mode": a["mode"], "simulated": a["simulated"]},
                    }
                ],
                "results": results,
                "properties": {
                    "safeReportFormat": doc["format"],
                    "profile": doc["profile"],
                    "releaseDecision": doc["executive_summary"]["release_decision"],
                    "releasePolicy": doc["reproducibility"]["release_policy"],
                    "reportContentSha256": doc["integrity"]["content_sha256"],
                    "statement": doc["executive_summary"]["statement"],
                },
            }
        ],
    }
    return json.dumps(sarif, indent=1, ensure_ascii=False) + "\n"


# ------------------------------------------------------------------------------------------------ Markdown
_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+\-.!|~>])")


def md(value: Any, limit: int = 500) -> str:
    """Escape hostile text for Markdown: no markup, links, images, HTML or line structure can be injected."""
    text = "" if value is None else str(value)
    text = re.sub(r"[\r\n\t\v\f  ]+", " ", text)[:limit]
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return _MD_SPECIAL.sub(r"\\\1", text)


def to_markdown(doc: dict[str, Any]) -> str:
    a, ex, rel = doc["assessment"], doc["executive_summary"], doc["release"]["gate"]
    L: list[str] = []
    L.append(f"# SAFE assessment report — {md(a['id'])}")
    L.append("")
    L.append(
        f"Profile: **{md(doc['profile'])}** · generated {md(doc['generated_at'])}"
        f" · SAFE {md(doc['generator']['version'])}"
    )
    L.append("")
    L.append("## Executive summary")
    L.append("")
    L.append(f"**Release decision: {md(ex['release_decision'])}** ({md(rel['policy_id'])} {md(rel['policy_version'])})")
    L.append("")
    L.append(md(ex["headline"], 1000))
    L.append("")
    for r in rel["reasons"]:
        L.append(f"- {md(r['level'])}: {md(r['message'], 600)} ({len(r['refs'])} reference(s))")
    L.append("")
    L.append(f"> {md(ex['statement'], 1000)}")
    L.append("")
    L.append("## Scope and target identity")
    L.append("")
    for t in doc["scope"]["targets"]:
        L.append(
            f"- {md(t['role'])}: **{md(t['name'])}** ({md(t['kind'])}), snapshot `{md(t['snapshot_sha256'])}`,"
            f" commit {md(t['snapshot_commit'])}"
        )
    sel = doc["scope"]["selected_disciplines"]
    L.append(f"- Disciplines: {md(', '.join(sel)) if sel else 'all applicable'}")
    L.append(f"- Assessment: {md(a['mode'])}, depth {md(a['depth'])}, state {md(a['state'])}")
    L.append("")
    L.append("## Findings by category")
    L.append("")
    L.append("| Category | Open findings |")
    L.append("|---|---|")
    for cat, n in doc["findings_summary"]["by_category"].items():
        L.append(f"| {md(CATEGORY_LABELS[cat])} | {n} |")
    L.append("")
    L.append("## Findings by evidence class")
    L.append("")
    L.append("| Class | Critical | High | Medium | Low | Info |")
    L.append("|---|---|---|---|---|---|")
    for cls, counts in doc["findings_summary"]["by_class_and_severity"].items():
        L.append(
            f"| {md(CLASS_LABELS[cls])} | "
            + " | ".join(str(counts[s]) for s in ("critical", "high", "medium", "low", "info"))
            + " |"
        )
    L.append("")
    L.append("## Findings")
    L.append("")
    L.append("| Ref | Class | Severity | Disposition | Title | Location | CWE |")
    L.append("|---|---|---|---|---|---|---|")
    for f in doc["findings"]:
        L.append(
            f"| `{md(f['ref'], 120)}` | {md(f['confirmation_class'])} | {md(_sev(f))} | {md(f['disposition'])} |"
            f" {md(f['title'], 200)} | {md(f.get('location'), 200)} | {md(', '.join(f.get('cwe', [])), 100)} |"
        )
    L.append("")
    L.append("## Verification coverage")
    L.append("")
    for m in doc["verification_coverage"]["catalogs"]:
        if "summary" not in m:
            L.append(f"- {md(m['catalog_id'])}: unavailable ({md(m.get('error'))})")
            continue
        s = m["summary"]
        L.append(
            f"- {md(m['catalog_id'])} {md(m['version'])}{' (synthetic test catalog)' if m.get('synthetic') else ''}:"
            f" verified {s['verified']['numerator']}/{s['verified']['denominator']}, assessed"
            f" {s['assessed']['numerator']}/{s['assessed']['denominator']}, NOT TESTED"
            f" {s['not_tested']['numerator']}/{s['not_tested']['denominator']}"
            f" (denominator: {md(s['denominator_definition'])})"
        )
    for c in doc["verification_coverage"]["checks"]:
        L.append(f"- check {md(c['ref'])}: {md(c['state'])} (pass {c['pass']}, fail {c['fail']})")
    L.append("")
    L.append("## Prioritized remediation")
    L.append("")
    for r in doc["remediation"]["recommendations"]:
        L.append(
            f"{r['priority']}. `{md(r['ref'], 120)}` ({md(r['severity'])}, {md(r['confirmation_class'])}):"
            f" {md(r['action'])}"
        )
    L.append("")
    L.append("## Risk acceptances and residual risk")
    L.append("")
    for x in doc["risk_acceptances"]:
        L.append(
            f"- {md(x['id'])}: {md(x['effective_state'])}, expires {md(x['expires_at'])}, refs"
            f" {md(', '.join(x['refs']), 400)}; residual: {md(x['residual_risk'], 400)}"
        )
    if not doc["risk_acceptances"]:
        L.append("- none")
    L.append("")
    L.append("## Limitations")
    L.append("")
    for x in doc["limitations"]:
        L.append(f"- {md(x, 800)}")
    L.append("")
    L.append("## Reproducibility")
    L.append("")
    for k, v in doc["reproducibility"].items():
        L.append(f"- {md(k)}: {md(json.dumps(v) if isinstance(v, list | dict) else v, 2000)}")
    L.append(f"- audit chain head: {md(doc['audit']['chain_head_sha256'])} ({doc['audit']['chain_entries']} entries)")
    L.append(f"- report content sha256: {md(doc['integrity']['content_sha256'])}")
    L.append("")
    return "\n".join(L)


# ------------------------------------------------------------------------------------------------ HTML
CSS = (
    "body{font:14px/1.5 system-ui,sans-serif;margin:2rem;max-width:72rem;color:#111;background:#fff}"
    "h1,h2{line-height:1.2}table{border-collapse:collapse;width:100%;margin:.5rem 0 1.5rem}"
    "th,td{border:1px solid #ccc;padding:.3rem .5rem;text-align:left;vertical-align:top;word-break:break-word}"
    "th{background:#f3f3f3}.d{font-weight:700;font-size:1.2rem}code{font-family:ui-monospace,monospace}"
    ".note{border-left:4px solid #888;padding:.25rem .75rem;background:#f8f8f8}"
)
CSS_HASH = base64.b64encode(hashlib.sha256(CSS.encode()).digest()).decode()
CSP = (
    f"default-src 'none'; style-src 'sha256-{CSS_HASH}'; img-src 'none'; script-src 'none'; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)


def h(value: Any, limit: int = 2000) -> str:
    return html.escape("" if value is None else str(value)[:limit], quote=True)


def _table(headers: list[str], rows: list[list[Any]]) -> str:
    head = "".join(f"<th>{h(x)}</th>" for x in headers)
    body = "".join("<tr>" + "".join(f"<td>{h(c)}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def to_html(doc: dict[str, Any]) -> str:
    a, ex, gate = doc["assessment"], doc["executive_summary"], doc["release"]["gate"]
    parts = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        f'<meta http-equiv="Content-Security-Policy" content="{h(CSP)}">',
        '<meta name="referrer" content="no-referrer">',
        f"<title>SAFE report {h(a['id'])}</title>",
        f"<style>{CSS}</style></head><body>",
        f"<h1>SAFE assessment report — {h(a['id'])}</h1>",
        f"<p>Profile {h(doc['profile'])} · generated {h(doc['generated_at'])}"
        f" · SAFE {h(doc['generator']['version'])}</p>",
        "<h2>Executive summary</h2>",
        f'<p class="d">Release decision: {h(ex["release_decision"])}</p>',
        f"<p>{h(ex['headline'])}</p>",
        _table(
            ["Level", "Reason", "References"],
            [[r["level"], r["message"], ", ".join(r["refs"])] for r in gate["reasons"]],
        ),
        f'<p class="note">{h(ex["statement"])}</p>',
        "<h2>Scope and target identity</h2>",
        _table(
            ["Role", "Name", "Kind", "Snapshot sha256", "Commit"],
            [
                [t["role"], t["name"], t["kind"], t["snapshot_sha256"], t["snapshot_commit"]]
                for t in doc["scope"]["targets"]
            ],
        ),
        "<h2>Findings by category</h2>",
        _table(
            ["Category", "Open findings"],
            [[CATEGORY_LABELS[c], n] for c, n in doc["findings_summary"]["by_category"].items()],
        ),
        "<h2>Findings by evidence class</h2>",
        _table(
            ["Class", "Critical", "High", "Medium", "Low", "Info"],
            [
                [CLASS_LABELS[c], *[n[s] for s in ("critical", "high", "medium", "low", "info")]]
                for c, n in doc["findings_summary"]["by_class_and_severity"].items()
            ],
        ),
        "<h2>Findings</h2>",
        _table(
            [
                "Ref",
                "Class",
                "Severity",
                "Disposition",
                "Validation",
                "Title",
                "Location",
                "CWE",
                "Production applicability",
            ],
            [
                [
                    f["ref"],
                    f["confirmation_class"],
                    _sev(f),
                    f["disposition"],
                    f.get("validation_state") or "",
                    f["title"],
                    f.get("location") or "",
                    ", ".join(f.get("cwe", [])),
                    f.get("production_applicability") or "",
                ]
                for f in doc["findings"]
            ],
        ),
        "<h2>Verification coverage</h2>",
        _table(
            ["Catalog", "Version", "Verified", "Assessed", "Not tested", "Synthetic"],
            [
                [
                    m["catalog_id"],
                    m.get("version", ""),
                    f"{m['summary']['verified']['numerator']}/{m['summary']['verified']['denominator']}"
                    if "summary" in m
                    else "n/a",
                    f"{m['summary']['assessed']['numerator']}/{m['summary']['assessed']['denominator']}"
                    if "summary" in m
                    else "n/a",
                    f"{m['summary']['not_tested']['numerator']}/{m['summary']['not_tested']['denominator']}"
                    if "summary" in m
                    else "n/a",
                    "yes" if m.get("synthetic") else "no",
                ]
                for m in doc["verification_coverage"]["catalogs"]
            ],
        ),
        "<h2>Prioritized remediation</h2>",
        _table(
            ["Priority", "Ref", "Severity", "Class", "Action"],
            [
                [r["priority"], r["ref"], r["severity"], r["confirmation_class"], r["action"]]
                for r in doc["remediation"]["recommendations"]
            ],
        ),
        "<h2>Risk acceptances</h2>",
        _table(
            ["Id", "State", "Expires", "References", "Residual risk"],
            [
                [x["id"], x["effective_state"], x["expires_at"], ", ".join(x["refs"]), x["residual_risk"]]
                for x in doc["risk_acceptances"]
            ],
        ),
        "<h2>Limitations</h2>",
        "<ul>" + "".join(f"<li>{h(x)}</li>" for x in doc["limitations"]) + "</ul>",
        "<h2>Reproducibility</h2>",
        _table(
            ["Item", "Value"],
            [[k, json.dumps(v) if isinstance(v, list | dict) else v] for k, v in doc["reproducibility"].items()],
        ),
        f"<p>Audit chain head {h(doc['audit']['chain_head_sha256'])} ({h(doc['audit']['chain_entries'])} entries) ·"
        f" report content sha256 {h(doc['integrity']['content_sha256'])}</p>",
        "</body></html>",
    ]
    return "\n".join(parts) + "\n"


# ------------------------------------------------------------------------------------------------ CSV
CSV_COLUMNS = [
    "ref",
    "source",
    "confirmation_class",
    "severity",
    "disposition",
    "awaiting_validation",
    "validation_state",
    "title",
    "location",
    "cwe",
    "cve",
    "cvss_score",
    "production_applicability",
    "tools",
    "evidence_ids",
    "category",
    "contextual_severity",
    "contextual_basis",
]
_FORMULA = re.compile(r"^[\s]*[=+\-@\t\r]")


def cell(value: Any) -> str:
    text = "" if value is None else str(value)
    text = text.replace("\x00", "")
    if _FORMULA.match(text) or text[:1] in ("\t", "\r"):
        return "'" + text
    return text


def to_csv(doc: dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, quoting=csv.QUOTE_ALL, lineterminator="\n")
    w.writerow(CSV_COLUMNS)
    for f in doc["findings"]:
        cvss = f.get("cvss")
        score = cvss.get("base_score") if isinstance(cvss, dict) else None
        row = [
            f["ref"],
            f["source"],
            f["confirmation_class"],
            f["severity"],
            f["disposition"],
            "yes" if f["awaiting_validation"] else "no",
            f.get("validation_state"),
            f["title"],
            f.get("location"),
            ";".join(f.get("cwe", [])),
            ";".join(f.get("cve", [])),
            score,
            f.get("production_applicability"),
            ";".join(f.get("tools", [])),
            ";".join(f.get("evidence_ids", [])),
            f["category"],  # appended last so existing column positions stay stable
            f.get("contextual_severity") or f["severity"],  # M11 C3: appended after category, same reason
            f.get("contextual_basis") or "",
        ]
        w.writerow([cell(c) for c in row])
    return buf.getvalue()


def _sev(f: dict[str, Any]) -> str:
    """Severity, with the contextual severity beside it when the declared deployment context changes it."""
    cs = f.get("contextual_severity")
    return f["severity"] if not cs or cs == f["severity"] else f"{f['severity']} (in context: {cs})"


RENDERERS = {"json": to_json, "sarif": to_sarif, "md": to_markdown, "html": to_html, "csv": to_csv}


def render(doc: dict[str, Any], fmt: str) -> str:
    if fmt not in RENDERERS:
        raise ValueError(f"unknown format {fmt!r}; choose from {', '.join(FORMATS)}")
    return RENDERERS[fmt](doc)
