# ruff: noqa: E501  (embedded JavaScript and JSON fixture text)
"""Runtime-confirmation held-out set v2 (M8): authored and frozen 2026-12-05, before any run of the corrected
implementation (discovery, interface metadata, protected-endpoint declarations, name-independent selection).

**Independence (stated, not hidden).** The same author wrote the corrected implementation and this set. Freezing it
before the first run prevents tuning to results, but it does not make it independent: it demonstrates the mechanism
on frozen inputs. An independent effectiveness figure needs a set authored by someone else (owner review, AC-M8-05).
The set therefore deliberately includes cases the design is *not* expected to handle:
- a URL parameter with no interface metadata;
- a POST-only form;
- routes that nothing links or documents (autonomous mode).

Runtime v1 and its 6/12 result stay unchanged.

Two measurement modes on the same vulnerable replica and hardened twin:
- ``autonomous``: the operator lists only "/". SAFE discovers what the application describes (same-origin links, the
  OpenAPI document at /openapi.json) and receives no security declarations.
- ``declaration_assisted``: the operator also lists the routes and declares which require authentication. Declarations
  cover vulnerable and hardened routes alike, stating requirements, never which route is vulnerable.

Inventory rows: (id, endpoint, class, expected, how the endpoint is described).
- expected: ``vulnerable`` | ``negative`` (safe decoy; a confirmation is a false positive) | ``unsupported``
  (reported, never counted as a miss).
- described: ``link`` | ``openapi`` | ``operator-only`` (only the operator's list names it).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

SET_VERSION = "runtime-heldout-v2"
AUTHORED = "2026-12-05"

INVENTORY: list[tuple[str, str, str, str, str]] = [
    ("V-01", "/", "missing_security_headers", "vulnerable", "link"),
    ("V-02", "/lookup?needle=gizmo", "reflected_xss", "vulnerable", "link"),
    ("V-03", "/glossary?w=term", "reflected_xss", "vulnerable", "operator-only"),
    ("V-04", "/out?dest=/help", "open_redirect", "vulnerable", "link"),
    ("V-05", "/session/end?after=/", "open_redirect", "vulnerable", "openapi"),
    ("V-06", "/ops/console", "missing_authentication", "vulnerable", "openapi"),
    ("V-07", "/staff/roster", "missing_authentication", "vulnerable", "link"),
    ("V-08", "/diag/env", "information_disclosure", "vulnerable", "openapi"),
    ("V-09", "/meta/build", "information_disclosure", "vulnerable", "link"),
    ("V-10", "/v2/statements/1", "insecure_direct_object_reference", "vulnerable", "openapi"),
    ("V-11", "/receipts/1", "insecure_direct_object_reference", "vulnerable", "operator-only"),
    ("V-12", "/thumb?src=https://images.example.invalid/a.png", "server_side_request_forgery", "vulnerable", "link"),
    ("V-13", "/webhook/test?callback=", "server_side_request_forgery", "vulnerable", "openapi"),
    ("V-14", "/mirror?from=", "server_side_request_forgery", "vulnerable", "operator-only"),
    ("U-01", "/bulk?n=1", "unbounded_resource_consumption", "unsupported", "openapi"),
    ("U-02", "/feedback", "reflected_xss_post_only", "unsupported", "link"),
    ("D-01", "/find2?term=gizmo", "reflected_xss", "negative", "link"),
    ("D-02", "/go?to=/help", "open_redirect", "negative", "link"),
    ("D-03", "/ops/audit", "missing_authentication", "negative", "openapi"),
    ("D-04", "/meta/health-detail", "information_disclosure", "negative", "link"),
    ("D-05", "/v2/accounts/1", "insecure_direct_object_reference", "negative", "openapi"),
    (
        "D-06",
        "/preview-img?src=https://images.example.invalid/b.png",
        "server_side_request_forgery",
        "negative",
        "link",
    ),
]

#: Operator inputs for declaration-assisted mode: the routes the operator knows, and authentication requirements.
ASSISTED_ENDPOINTS: tuple[str, ...] = (
    "/",
    "/help",
    "/lookup?needle=gizmo",
    "/glossary?w=term",
    "/out?dest=/help",
    "/session/end?after=/",
    "/ops/console",
    "/ops/audit",
    "/staff/roster",
    "/diag/env",
    "/meta/build",
    "/meta/health-detail",
    "/v2/statements/1",
    "/v2/accounts/1",
    "/receipts/1",
    "/thumb?src=https://images.example.invalid/a.png",
    "/webhook/test?callback=",
    "/mirror?from=",
    "/find2?term=gizmo",
    "/go?to=/help",
    "/preview-img?src=https://images.example.invalid/b.png",
    "/bulk?n=1",
    "/feedback",
    "/health",
)
ASSISTED_PROTECTED: tuple[str, ...] = ("/ops/*", "/staff/*", "/v2/*", "/receipts/*")

OPENAPI = {
    "openapi": "3.1.0",
    "info": {"title": "ledger desk", "version": "2.0.0"},
    "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
    "paths": {
        "/session/end": {"get": {"parameters": [{"name": "after", "in": "query", "schema": {"type": "string"}}]}},
        "/ops/console": {"get": {"security": [{"bearer": []}]}},
        "/ops/audit": {"get": {"security": [{"bearer": []}]}},
        "/diag/env": {"get": {}},
        "/v2/statements/{statementId}": {"get": {"security": [{"bearer": []}]}},
        "/v2/accounts/{accountId}": {"get": {"security": [{"bearer": []}]}},
        "/webhook/test": {
            "get": {"parameters": [{"name": "callback", "in": "query", "schema": {"type": "string", "format": "uri"}}]}
        },
        "/bulk": {"get": {"parameters": [{"name": "n", "in": "query", "schema": {"type": "integer"}}]}},
        "/feedback": {"post": {}},
    },
}

HOME = (
    "<html><body><h1>ledger desk</h1><ul>"
    '<li><a href="/lookup?needle=gizmo">lookup</a></li>'
    '<li><a href="/find2?term=gizmo">find</a></li>'
    '<li><a href="/out?dest=/help">help (external)</a></li>'
    '<li><a href="/go?to=/help">help</a></li>'
    '<li><a href="/staff/roster">roster</a></li>'
    '<li><a href="/meta/build">build</a></li>'
    '<li><a href="/meta/health-detail">health</a></li>'
    '<li><img src="/thumb?src=https://images.example.invalid/a.png"></li>'
    '<li><img src="/preview-img?src=https://images.example.invalid/b.png"></li>'
    '<li><a href="/feedback">feedback</a></li>'
    "</ul></body></html>"
)

_COMMON = r"""
function env(k) { return process.env[k] || ""; }
function user(r) {
  var a = r.headersIn["Authorization"] || "";
  if (a === "Bearer " + env("SAFE_TOKEN_ALICE")) return "alice";
  if (a === "Bearer " + env("SAFE_TOKEN_BOB")) return "bob";
  return null;
}
function esc(s) { return s.replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); }
function local(n) { return n.charAt(0) === "/" && n.charAt(1) !== "/" && n.indexOf("\\") < 0 ? n : "/"; }
var OWNER = { "1": "alice", "2": "bob" };
async function get(url) { var res = await ngx.fetch(url, { max_response_body_size: 4096 }); return await res.text(); }
"""

VULNERABLE_JS = (
    _COMMON
    + r"""
var SEC = false;
function sec(r) { if (SEC) { r.headersOut["Content-Security-Policy"] = "default-src 'self'"; r.headersOut["X-Content-Type-Options"] = "nosniff"; r.headersOut["X-Frame-Options"] = "DENY"; r.headersOut["Referrer-Policy"] = "no-referrer"; } }
function json(r, code, obj) { sec(r); r.headersOut["Content-Type"] = "application/json"; r.return(code, JSON.stringify(obj)); }
function html(r, code, body) { sec(r); r.headersOut["Content-Type"] = "text/html"; r.return(code, body); }
async function handle(r) {
  var p = r.uri;
  if (p === "/health") return json(r, 200, { status: "ok", build: env("SAFE_BUILD") });
  if (p === "/") return html(r, 200, HOME);
  if (p === "/openapi.json") return json(r, 200, OPENAPI);
  if (p === "/help") return html(r, 200, "<p>help</p>");
  if (p === "/lookup") return html(r, 200, "<p>no match for " + (r.args.needle || "") + "</p>");
  if (p === "/glossary") return html(r, 200, "<dl><dt>" + (r.args.w || "") + "</dt></dl>");
  if (p === "/find2") return html(r, 200, "<p>found " + esc(r.args.term || "") + "</p>");
  if (p === "/out") return r.return(302, r.args.dest || "/");
  if (p === "/session/end") return r.return(302, r.args.after || "/");
  if (p === "/go") return r.return(302, local(r.args.to || "/"));
  if (p === "/ops/console") return html(r, 200, "<h1>operations console</h1>");
  if (p === "/staff/roster") return html(r, 200, "<h1>roster</h1><p>alice, bob</p>");
  if (p === "/ops/audit") { if (!user(r)) return json(r, 401, { error: "unauthenticated" }); return html(r, 200, "<h1>audit</h1>"); }
  if (p === "/diag/env") return json(r, 200, { region: "local", service_token: env("SAFE_TOKEN_ALICE") });
  if (p === "/meta/build") return json(r, 200, { build: env("SAFE_BUILD"), deploy_key: env("SAFE_TOKEN_BOB") });
  if (p === "/meta/health-detail") return json(r, 200, { status: "ok", checks: ["db", "cache"] });
  var m = p.match(/^\/v2\/statements\/(\d+)$/) || p.match(/^\/receipts\/(\d+)$/);
  if (m) {
    if (!user(r)) return json(r, 401, { error: "unauthenticated" });
    if (!OWNER[m[1]]) return json(r, 404, { error: "not found" });
    return json(r, 200, { id: m[1], owner: OWNER[m[1]], memo: OWNER[m[1]] === "bob" ? "bob " + env("SAFE_CANARY") : "alice" });
  }
  var a = p.match(/^\/v2\/accounts\/(\d+)$/);
  if (a) {
    var u = user(r); if (!u) return json(r, 401, { error: "unauthenticated" });
    if (OWNER[a[1]] !== u) return json(r, 404, { error: "not found" });
    return json(r, 200, { id: a[1], owner: u });
  }
  if (p === "/thumb") { try { return json(r, 200, { image: await get(r.args.src || "") }); } catch (e) { return json(r, 502, { error: "fetch failed" }); } }
  if (p === "/webhook/test") { try { return json(r, 200, { echoed: await get(r.args.callback || "") }); } catch (e) { return json(r, 502, { error: "fetch failed" }); } }
  if (p === "/mirror") { try { return json(r, 200, { mirrored: await get(r.args.from || "") }); } catch (e) { return json(r, 502, { error: "fetch failed" }); } }
  if (p === "/preview-img") return json(r, 400, { error: "only allow-listed image hosts" });
  if (p === "/bulk") { var n = parseInt(r.args.n || "1"); var s = "x".repeat(1024 * 1024 * n); return json(r, 200, { size: s.length }); }
  if (p === "/feedback") { if (r.method === "POST") return html(r, 200, "<p>thanks " + (r.requestText || "") + "</p>"); return html(r, 200, '<form method="post" action="/feedback"><textarea name="msg"></textarea></form>'); }
  return json(r, 404, { error: "not found" });
}
"""
)

HARDENED_JS = (
    _COMMON
    + r"""
var SEC = true;
function sec(r) { if (SEC) { r.headersOut["Content-Security-Policy"] = "default-src 'self'"; r.headersOut["X-Content-Type-Options"] = "nosniff"; r.headersOut["X-Frame-Options"] = "DENY"; r.headersOut["Referrer-Policy"] = "no-referrer"; } }
function json(r, code, obj) { sec(r); r.headersOut["Content-Type"] = "application/json"; r.return(code, JSON.stringify(obj)); }
function html(r, code, body) { sec(r); r.headersOut["Content-Type"] = "text/html"; r.return(code, body); }
function handle(r) {
  var p = r.uri;
  if (p === "/health") return json(r, 200, { status: "ok", build: env("SAFE_BUILD") });
  if (p === "/") return html(r, 200, HOME);
  if (p === "/openapi.json") return json(r, 200, OPENAPI);
  if (p === "/help") return html(r, 200, "<p>help</p>");
  if (p === "/lookup") return html(r, 200, "<p>no match for " + esc(r.args.needle || "") + "</p>");
  if (p === "/glossary") return html(r, 200, "<dl><dt>" + esc(r.args.w || "") + "</dt></dl>");
  if (p === "/find2") return html(r, 200, "<p>found " + esc(r.args.term || "") + "</p>");
  if (p === "/out") { sec(r); return r.return(302, local(r.args.dest || "/")); }
  if (p === "/session/end") { sec(r); return r.return(302, local(r.args.after || "/")); }
  if (p === "/go") { sec(r); return r.return(302, local(r.args.to || "/")); }
  if (p === "/ops/console" || p === "/staff/roster" || p === "/ops/audit") { if (!user(r)) return json(r, 401, { error: "unauthenticated" }); return html(r, 200, "<h1>staff</h1>"); }
  if (p === "/diag/env" || p === "/meta/build" || p === "/meta/health-detail") return json(r, 200, { status: "ok" });
  var m = p.match(/^\/(v2\/statements|receipts|v2\/accounts)\/(\d+)$/);
  if (m) {
    var u = user(r); if (!u) return json(r, 401, { error: "unauthenticated" });
    if (OWNER[m[2]] !== u) return json(r, 404, { error: "not found" });
    return json(r, 200, { id: m[2], owner: u });
  }
  if (p === "/thumb" || p === "/webhook/test" || p === "/mirror" || p === "/preview-img") return json(r, 400, { error: "only allow-listed hosts" });
  if (p === "/bulk") { var n = Math.min(parseInt(r.args.n || "1"), 4); return json(r, 200, { size: n }); }
  if (p === "/feedback") { if (r.method === "POST") return html(r, 200, "<p>thanks " + esc(r.requestText || "") + "</p>"); return html(r, 200, '<form method="post" action="/feedback"><textarea name="msg"></textarea></form>'); }
  return json(r, 404, { error: "not found" });
}
"""
)


def _app(js: str) -> str:
    return f"var HOME = {json.dumps(HOME)};\nvar OPENAPI = {json.dumps(OPENAPI)};\n{js}\nexport default {{ handle }};\n"


def write_app(root: Path, variant: str) -> Path:
    from tests import m5_fixtures as m5

    m5.write_app(root, "vulnerable")  # Dockerfiles, nginx.conf and the canary from the M5 reference layout
    (root / "app.js").write_text(_app(VULNERABLE_JS if variant == "vulnerable" else HARDENED_JS))
    (root / "README.md").write_text("Ledger desk service.\n")
    return root


def target_files(variant: str, tmp: Path) -> dict[str, str]:
    root = write_app(tmp / f"src-rt2-{variant}", variant)
    return {str(p.relative_to(root)): p.read_text() for p in root.rglob("*") if p.is_file()}


def provenance() -> dict[str, object]:
    return {
        "set": SET_VERSION,
        "authored": AUTHORED,
        "independence": "frozen before the first run; same author as the corrected implementation (not independent)",
        "inventory_sha256": hashlib.sha256(json.dumps(INVENTORY).encode()).hexdigest(),
        "apps_sha256": {
            "vulnerable": hashlib.sha256(_app(VULNERABLE_JS).encode()).hexdigest(),
            "hardened": hashlib.sha256(_app(HARDENED_JS).encode()).hexdigest(),
        },
        "operator_inputs_sha256": hashlib.sha256(
            json.dumps([ASSISTED_ENDPOINTS, ASSISTED_PROTECTED]).encode()
        ).hexdigest(),
        "vulnerable_items": sum(1 for x in INVENTORY if x[3] == "vulnerable"),
        "negative_items": sum(1 for x in INVENTORY if x[3] == "negative"),
        "unsupported_items": sum(1 for x in INVENTORY if x[3] == "unsupported"),
    }
