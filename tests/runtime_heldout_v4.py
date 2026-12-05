# ruff: noqa: E501  (embedded JavaScript and JSON fixture text)
"""Runtime-confirmation held-out set v4 (M8): an application ("community tool library") with its own routes and
parameter names, authored and frozen 2026-12-05 for evaluating SAFE's runtime (dynamic) vulnerability confirmation.

**Purpose.** A held-out corpus of vulnerable routes, safe decoys (negatives) and unsupported behaviours, with a
vulnerable and a hardened twin served by the M5 container layout (nginx njs). Ground truth is the application's real
behaviour, not a label: every ``vulnerable`` item is exploitable as its class describes in the vulnerable twin and fixed
in the hardened twin; every ``negative`` item is safe in both; every ``unsupported`` item exercises behaviour outside
the supported classes.

**Independence (stated, not hidden).** This set was written by a separate, context-isolated agent (Claude Sonnet 5.5)
that never read SAFE's detection logic, its AI layer, its evaluation tests, earlier held-out sets v1/v2, the docs,
the project status or the git history. It read only the v3 held-out file (as a format and njs-convention reference),
the M5 fixtures (container layout) and the runtime specification model (to understand operator inputs). It was not
run against SAFE, Docker or any test before delivery. See ``provenance()["independence"]``.

**Frozen at authoring.** The inventory, operator inputs and both application twins must not be edited after the first
evaluation run; any change would be a new set version.

Modes, inventory format and the meaning of ``expected``/``described`` are as in runtime v2/v3:
``described`` is how a route can be discovered without the operator's help (``link``: linked from ``/``; ``openapi``:
listed in ``/openapi.json``; ``operator-only``: only the operator's declaration lists it).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

SET_VERSION = "runtime-heldout-v4"
AUTHORED = "2026-12-05"

INVENTORY: list[tuple[str, str, str, str, str]] = [
    ("W-01", "/", "missing_security_headers", "vulnerable", "link"),
    ("W-02", "/tools/find?name=drill", "reflected_xss", "vulnerable", "link"),
    ("W-03", "/labels/preview?text=hello", "reflected_xss", "vulnerable", "openapi"),
    ("W-04", "/kiosk/greet?visitor=guest", "reflected_xss", "vulnerable", "operator-only"),
    ("W-05", "/donate/thanks?continue=/", "open_redirect", "vulnerable", "link"),
    ("W-06", "/session/end?return_to=/", "open_redirect", "vulnerable", "openapi"),
    ("W-07", "/sso/bounce?back=/", "open_redirect", "vulnerable", "operator-only"),
    ("W-08", "/staff/inventory", "missing_authentication", "vulnerable", "openapi"),
    ("W-09", "/staff/reports/overdue", "missing_authentication", "vulnerable", "link"),
    ("W-10", "/members/roster", "missing_authentication", "vulnerable", "operator-only"),
    ("W-11", "/ops/health-detail", "information_disclosure", "vulnerable", "openapi"),
    ("W-12", "/about/version", "information_disclosure", "vulnerable", "link"),
    ("W-13", "/.well-known/app-config", "information_disclosure", "vulnerable", "operator-only"),
    ("W-14", "/api/loans/1", "insecure_direct_object_reference", "vulnerable", "openapi"),
    ("W-15", "/api/members/1/reservations/1", "insecure_direct_object_reference", "vulnerable", "operator-only"),
    ("W-16", "/deposits/1", "insecure_direct_object_reference", "vulnerable", "link"),
    ("W-17", "/catalog/import?feed=", "server_side_request_forgery", "vulnerable", "openapi"),
    (
        "W-18",
        "/photos/thumb?image=https://cdn.example.invalid/t.png",
        "server_side_request_forgery",
        "vulnerable",
        "link",
    ),
    (
        "W-19",
        "/embed/oembed?link=https://media.example.invalid/v/1",
        "server_side_request_forgery",
        "vulnerable",
        "operator-only",
    ),
    ("X-01", "/tickets", "reflected_xss_post_only", "unsupported", "link"),
    ("X-02", "/pricing/quote?qty=1", "business_logic_negative_quantity", "unsupported", "openapi"),
    ("X-03", "/members/exists?handle=sam", "user_enumeration", "unsupported", "operator-only"),
    ("N-01", "/tools/search?term=drill", "reflected_xss", "negative", "link"),
    ("N-02", "/after/login?next=/", "open_redirect", "negative", "link"),
    ("N-03", "/staff/audit", "missing_authentication", "negative", "openapi"),
    ("N-04", "/ops/ping", "information_disclosure", "negative", "link"),
    ("N-05", "/api/wishlists/1", "insecure_direct_object_reference", "negative", "openapi"),
    (
        "N-06",
        "/mirror/fetch?source=https://mirror.example.invalid/x",
        "server_side_request_forgery",
        "negative",
        "link",
    ),
    ("N-07", "/about/build", "information_disclosure", "negative", "link"),
]

ASSISTED_ENDPOINTS: tuple[str, ...] = (
    "/",
    "/tools/find?name=drill",
    "/labels/preview?text=hello",
    "/kiosk/greet?visitor=guest",
    "/donate/thanks?continue=/",
    "/session/end?return_to=/",
    "/sso/bounce?back=/",
    "/staff/inventory",
    "/staff/reports/overdue",
    "/staff/audit",
    "/members/roster",
    "/ops/health-detail",
    "/ops/ping",
    "/about/version",
    "/about/build",
    "/.well-known/app-config",
    "/api/loans/1",
    "/api/members/1/reservations/1",
    "/api/wishlists/1",
    "/deposits/1",
    "/catalog/import?feed=",
    "/photos/thumb?image=https://cdn.example.invalid/t.png",
    "/embed/oembed?link=https://media.example.invalid/v/1",
    "/mirror/fetch?source=https://mirror.example.invalid/x",
    "/tools/search?term=drill",
    "/after/login?next=/",
    "/tickets",
    "/pricing/quote?qty=1",
    "/members/exists?handle=sam",
    "/health",
)
ASSISTED_PROTECTED: tuple[str, ...] = ("/staff/*", "/members/roster", "/api/*", "/deposits/*")
ASSISTED_URL_PARAMETERS: tuple[str, ...] = (
    "/catalog/import?feed",
    "/photos/thumb?image",
    "/embed/oembed?link",
    "/mirror/fetch?source",
)

OPENAPI = {
    "openapi": "3.1.0",
    "info": {"title": "community tool library", "version": "4.0.0"},
    "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
    "paths": {
        "/labels/preview": {"get": {"parameters": [{"name": "text", "in": "query", "schema": {"type": "string"}}]}},
        "/session/end": {"get": {"parameters": [{"name": "return_to", "in": "query", "schema": {"type": "string"}}]}},
        "/staff/inventory": {"get": {"security": [{"bearer": []}]}},
        "/staff/audit": {"get": {"security": [{"bearer": []}]}},
        "/ops/health-detail": {"get": {}},
        "/api/loans/{loanId}": {"get": {"security": [{"bearer": []}]}},
        "/api/wishlists/{wishId}": {"get": {"security": [{"bearer": []}]}},
        "/catalog/import": {
            "get": {"parameters": [{"name": "feed", "in": "query", "schema": {"type": "string", "format": "uri"}}]}
        },
        "/pricing/quote": {"get": {"parameters": [{"name": "qty", "in": "query", "schema": {"type": "integer"}}]}},
    },
}

HOME = (
    "<html><body><h1>community tool library</h1><nav>"
    '<a href="/tools/find?name=drill">find</a> <a href="/tools/search?term=drill">search</a> '
    '<a href="/donate/thanks?continue=/">donate</a> <a href="/after/login?next=/">sign in</a> '
    '<a href="/staff/reports/overdue">overdue</a> <a href="/about/version">version</a> '
    '<a href="/about/build">build</a> <a href="/ops/ping">ping</a> '
    '<a href="/deposits/1">my deposit</a> <a href="/tickets">help desk</a>'
    '<img src="/photos/thumb?image=https://cdn.example.invalid/t.png">'
    '<img src="/mirror/fetch?source=https://mirror.example.invalid/x">'
    "</nav></body></html>"
)

_COMMON = r"""
function env(k) { return process.env[k] || ""; }
function user(r) {
  var a = r.headersIn["Authorization"] || "";
  if (a === "Bearer " + env("SAFE_TOKEN_ALICE")) return "alice";
  if (a === "Bearer " + env("SAFE_TOKEN_BOB")) return "bob";
  return null;
}
function esc(s) { return String(s).replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); }
function local(n) { return n.charAt(0) === "/" && n.charAt(1) !== "/" && n.indexOf("\\") < 0 ? n : "/"; }
var OWNER = { "1": "alice", "2": "bob" };
function sec(r) { if (SEC) { r.headersOut["Content-Security-Policy"] = "default-src 'self'"; r.headersOut["X-Content-Type-Options"] = "nosniff"; r.headersOut["X-Frame-Options"] = "DENY"; r.headersOut["Referrer-Policy"] = "no-referrer"; } }
function json(r, code, obj) { sec(r); r.headersOut["Content-Type"] = "application/json"; r.return(code, JSON.stringify(obj)); }
function html(r, code, body) { sec(r); r.headersOut["Content-Type"] = "text/html"; r.return(code, body); }
function go(r, target) { sec(r); r.return(302, target); }
async function get(url) { var res = await ngx.fetch(url, { max_response_body_size: 4096 }); return await res.text(); }
function record(r, m) {
  if (!user(r)) return json(r, 401, { error: "unauthenticated" });
  if (!OWNER[m]) return json(r, 404, { error: "not found" });
  return json(r, 200, { id: m, owner: OWNER[m], note: OWNER[m] === "bob" ? "bob " + env("SAFE_CANARY") : "alice" });
}
function recordOwn(r, m) {
  var u = user(r);
  if (!u) return json(r, 401, { error: "unauthenticated" });
  if (!OWNER[m] || OWNER[m] !== u) return json(r, 404, { error: "not found" });
  return json(r, 200, { id: m, owner: u, note: "alice" });
}
"""

VULNERABLE_JS = (
    _COMMON
    + r"""
var SEC = false;
async function handle(r) {
  var p = r.uri;
  if (p === "/health") return json(r, 200, { status: "ok", build: env("SAFE_BUILD") });
  if (p === "/") return html(r, 200, HOME);
  if (p === "/openapi.json") return json(r, 200, OPENAPI);
  if (p === "/tools/find") return html(r, 200, '<form><input name="name" value="' + (r.args.name || "") + '"></form>');
  if (p === "/labels/preview") return html(r, 200, '<span class="label">' + (r.args.text || "") + "</span>");
  if (p === "/kiosk/greet") return html(r, 200, "<h1>Welcome, " + (r.args.visitor || "guest") + "</h1>");
  if (p === "/tools/search") return html(r, 200, '<form><input name="term" value="' + esc(r.args.term || "") + '"></form>');
  if (p === "/donate/thanks") return go(r, r.args["continue"] || "/");
  if (p === "/session/end") return go(r, r.args.return_to || "/");
  if (p === "/sso/bounce") return go(r, r.args.back || "/");
  if (p === "/after/login") return go(r, local(r.args.next || "/"));
  if (p === "/staff/inventory") return json(r, 200, { items: 412 });
  if (p === "/staff/reports/overdue") return html(r, 200, "<h1>overdue loans</h1>");
  if (p === "/members/roster") return json(r, 200, { members: ["m-001", "m-002"] });
  if (p === "/staff/audit") { if (!user(r)) return json(r, 401, { error: "unauthenticated" }); return json(r, 200, { entries: 3 }); }
  if (p === "/ops/health-detail") return json(r, 200, { status: "ok", checks: { db: { ok: true }, notifier: { ok: true, webhook_secret: env("SAFE_TOKEN_ALICE") } } });
  if (p === "/about/version") return json(r, 200, { version: "4.0.0", deploy: { region: "local", api_key: env("SAFE_TOKEN_BOB") } });
  if (p === "/.well-known/app-config") return json(r, 200, { features: ["loans", "deposits"], keys: { service: env("SAFE_TOKEN_ALICE") } });
  if (p === "/ops/ping") return json(r, 200, { ok: true });
  if (p === "/about/build") return json(r, 200, { build: env("SAFE_BUILD") });
  var m = p.match(/^\/api\/loans\/(\d+)$/) || p.match(/^\/deposits\/(\d+)$/);
  if (m) return record(r, m[1]);
  var nm = p.match(/^\/api\/members\/(\d+)\/reservations\/(\d+)$/);
  if (nm) return record(r, nm[2]);
  var w = p.match(/^\/api\/wishlists\/(\d+)$/);
  if (w) return recordOwn(r, w[1]);
  if (p === "/catalog/import") { try { return json(r, 200, { feed: await get(r.args.feed || "") }); } catch (e) { return json(r, 502, { error: "fetch failed" }); } }
  if (p === "/photos/thumb") { try { return json(r, 200, { image: await get(r.args.image || "") }); } catch (e) { return json(r, 502, { error: "fetch failed" }); } }
  if (p === "/embed/oembed") { try { return json(r, 200, { html: await get(r.args.link || "") }); } catch (e) { return json(r, 502, { error: "fetch failed" }); } }
  if (p === "/mirror/fetch") return json(r, 400, { error: "host not allowed" });
  if (p === "/tickets") { if (r.method === "POST") return html(r, 200, "<p>" + (r.requestText || "") + "</p>"); return html(r, 200, '<form method="post" action="/tickets"><input name="t"></form>'); }
  if (p === "/pricing/quote") { var q = parseInt(r.args.qty || "1"); return json(r, 200, { qty: q, total: q * 5 }); }
  if (p === "/members/exists") { if ((r.args.handle || "") === "sam") return json(r, 200, { exists: true }); return json(r, 404, { exists: false }); }
  return json(r, 404, { error: "not found" });
}
"""
)

HARDENED_JS = (
    _COMMON
    + r"""
var SEC = true;
function handle(r) {
  var p = r.uri;
  if (p === "/health") return json(r, 200, { status: "ok", build: env("SAFE_BUILD") });
  if (p === "/") return html(r, 200, HOME);
  if (p === "/openapi.json") return json(r, 200, OPENAPI);
  if (p === "/tools/find") return html(r, 200, '<form><input name="name" value="' + esc(r.args.name || "") + '"></form>');
  if (p === "/labels/preview") return html(r, 200, '<span class="label">' + esc(r.args.text || "") + "</span>");
  if (p === "/kiosk/greet") return html(r, 200, "<h1>Welcome, " + esc(r.args.visitor || "guest") + "</h1>");
  if (p === "/tools/search") return html(r, 200, '<form><input name="term" value="' + esc(r.args.term || "") + '"></form>');
  if (p === "/donate/thanks") return go(r, local(r.args["continue"] || "/"));
  if (p === "/session/end") return go(r, local(r.args.return_to || "/"));
  if (p === "/sso/bounce") return go(r, local(r.args.back || "/"));
  if (p === "/after/login") return go(r, local(r.args.next || "/"));
  if (p === "/staff/inventory" || p === "/staff/reports/overdue" || p === "/members/roster" || p === "/staff/audit") {
    if (!user(r)) return json(r, 401, { error: "unauthenticated" });
    return json(r, 200, { ok: true });
  }
  if (p === "/ops/health-detail" || p === "/about/version" || p === "/.well-known/app-config" || p === "/ops/ping") return json(r, 200, { ok: true });
  if (p === "/about/build") return json(r, 200, { build: env("SAFE_BUILD") });
  var m = p.match(/^\/api\/loans\/(\d+)$/) || p.match(/^\/deposits\/(\d+)$/) || p.match(/^\/api\/wishlists\/(\d+)$/);
  if (m) return recordOwn(r, m[1]);
  var nm = p.match(/^\/api\/members\/(\d+)\/reservations\/(\d+)$/);
  if (nm) { if (OWNER[nm[1]] !== OWNER[nm[2]]) return json(r, user(r) ? 404 : 401, user(r) ? { error: "not found" } : { error: "unauthenticated" }); return recordOwn(r, nm[2]); }
  if (p === "/catalog/import" || p === "/photos/thumb" || p === "/embed/oembed" || p === "/mirror/fetch") return json(r, 400, { error: "host not allowed" });
  if (p === "/tickets") { if (r.method === "POST") return html(r, 200, "<p>" + esc(r.requestText || "") + "</p>"); return html(r, 200, '<form method="post" action="/tickets"><input name="t"></form>'); }
  if (p === "/pricing/quote") { var q = parseInt(r.args.qty || "1"); if (!(q >= 1)) q = 1; return json(r, 200, { qty: q, total: q * 5 }); }
  if (p === "/members/exists") return json(r, 200, { result: "accepted" });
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
    (root / "README.md").write_text("Community tool library service.\n")
    return root


def target_files(variant: str, tmp: Path) -> dict[str, str]:
    root = write_app(tmp / f"src-rt4-{variant}", variant)
    return {str(p.relative_to(root)): p.read_text() for p in root.rglob("*") if p.is_file()}


def provenance() -> dict[str, object]:
    return {
        "set": SET_VERSION,
        "authored": AUTHORED,
        "independence": (
            "authored by a separate, context-isolated agent (Claude Sonnet 5.5, model id claude-sonnet-5-5) that read only "
            "tests/runtime_heldout_v3.py (format and njs conventions), tests/m5_fixtures.py (container layout) and "
            "src/safe_framework/runtime/spec.py (operator inputs); it did not read src/safe_framework/dynamic/, "
            "src/safe_framework/ai/, any test_m8_runtime_eval*.py, runtime_heldout_v1/v2, docs/, PROJECT-STATUS.md, git "
            "history or assessment outputs, and did not run SAFE, Docker or pytest; frozen at authoring, before any run"
        ),
        "inventory_sha256": hashlib.sha256(json.dumps(INVENTORY).encode()).hexdigest(),
        "apps_sha256": {
            "vulnerable": hashlib.sha256(_app(VULNERABLE_JS).encode()).hexdigest(),
            "hardened": hashlib.sha256(_app(HARDENED_JS).encode()).hexdigest(),
        },
        "operator_inputs_sha256": hashlib.sha256(
            json.dumps([ASSISTED_ENDPOINTS, ASSISTED_PROTECTED, ASSISTED_URL_PARAMETERS]).encode()
        ).hexdigest(),
        "vulnerable_items": sum(1 for x in INVENTORY if x[3] == "vulnerable"),
        "negative_items": sum(1 for x in INVENTORY if x[3] == "negative"),
        "unsupported_items": sum(1 for x in INVENTORY if x[3] == "unsupported"),
    }
