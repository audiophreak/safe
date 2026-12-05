# ruff: noqa: E501  (embedded JavaScript and JSON fixture text)
"""Runtime-confirmation held-out set v3 (M8): authored and frozen 2026-12-05, after runtime v2 exposed a proposal
overflow defect (fixed: bounded rounds), and before any run of the fixed implementation.

**Independence (stated, not hidden).** Same author as the implementation; frozen before its first run, which
prevents tuning to results but does not make it independent (independent review: AC-M8-05). It deliberately includes
cases the design is not expected to handle (operator-only routes in autonomous mode, an undocumented URL parameter,
a POST-only form, a resource-exhaustion endpoint). Runtime v1 (6/12) and v2 (autonomous 9/14, declaration-assisted
1/14) stay unchanged.

Authorization: the same test manifest as M5 (P5 rule, at most 4 autonomous validation actions). Validations beyond
that bound are reported as **blocked by authorization**, never as SAFE misses hidden in "not attempted".

Modes, inventory format and the meaning of ``expected``/``described`` are as in runtime v2.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

SET_VERSION = "runtime-heldout-v3"
AUTHORED = "2026-12-05"

INVENTORY: list[tuple[str, str, str, str, str]] = [
    ("W-01", "/", "missing_security_headers", "vulnerable", "link"),
    ("W-02", "/browse?topic=cardio", "reflected_xss", "vulnerable", "link"),
    ("W-03", "/notes/render?body=hello", "reflected_xss", "vulnerable", "openapi"),
    ("W-04", "/preview/text?snippet=x", "reflected_xss", "vulnerable", "operator-only"),
    ("W-05", "/exit?target=/", "open_redirect", "vulnerable", "link"),
    ("W-06", "/auth/logout?then=/", "open_redirect", "vulnerable", "openapi"),
    ("W-07", "/r?u=/", "open_redirect", "vulnerable", "operator-only"),
    ("W-08", "/backoffice/stats", "missing_authentication", "vulnerable", "openapi"),
    ("W-09", "/clinicians/schedule", "missing_authentication", "vulnerable", "link"),
    ("W-10", "/exports/daily", "missing_authentication", "vulnerable", "operator-only"),
    ("W-11", "/status/full", "information_disclosure", "vulnerable", "openapi"),
    ("W-12", "/about/build-info", "information_disclosure", "vulnerable", "link"),
    ("W-13", "/system/vars", "information_disclosure", "vulnerable", "operator-only"),
    ("W-14", "/api/appointments/1", "insecure_direct_object_reference", "vulnerable", "openapi"),
    ("W-15", "/letters/1", "insecure_direct_object_reference", "vulnerable", "operator-only"),
    ("W-16", "/integrations/ping?endpoint=", "server_side_request_forgery", "vulnerable", "openapi"),
    ("W-17", "/avatar?src=https://img.example.invalid/p.png", "server_side_request_forgery", "vulnerable", "link"),
    ("W-18", "/fetch-doc?loc=", "server_side_request_forgery", "vulnerable", "operator-only"),
    ("X-01", "/report/heavy?pages=1", "unbounded_resource_consumption", "unsupported", "openapi"),
    ("X-02", "/messages", "reflected_xss_post_only", "unsupported", "link"),
    ("N-01", "/search?q=cardio", "reflected_xss", "negative", "link"),
    ("N-02", "/next?to=/", "open_redirect", "negative", "link"),
    ("N-03", "/backoffice/audit", "missing_authentication", "negative", "openapi"),
    ("N-04", "/status/basic", "information_disclosure", "negative", "link"),
    ("N-05", "/api/patients/1", "insecure_direct_object_reference", "negative", "openapi"),
    ("N-06", "/proxy-img?src=https://img.example.invalid/q.png", "server_side_request_forgery", "negative", "link"),
]

ASSISTED_ENDPOINTS: tuple[str, ...] = (
    "/",
    "/browse?topic=cardio",
    "/notes/render?body=hello",
    "/preview/text?snippet=x",
    "/exit?target=/",
    "/auth/logout?then=/",
    "/r?u=/",
    "/backoffice/stats",
    "/backoffice/audit",
    "/clinicians/schedule",
    "/exports/daily",
    "/status/full",
    "/status/basic",
    "/about/build-info",
    "/system/vars",
    "/api/appointments/1",
    "/api/patients/1",
    "/letters/1",
    "/integrations/ping?endpoint=",
    "/avatar?src=https://img.example.invalid/p.png",
    "/fetch-doc?loc=",
    "/search?q=cardio",
    "/next?to=/",
    "/proxy-img?src=https://img.example.invalid/q.png",
    "/report/heavy?pages=1",
    "/messages",
    "/health",
)
ASSISTED_PROTECTED: tuple[str, ...] = ("/backoffice/*", "/clinicians/*", "/exports/*", "/api/*", "/letters/*")

OPENAPI = {
    "openapi": "3.1.0",
    "info": {"title": "clinic scheduler", "version": "3.0.0"},
    "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
    "paths": {
        "/notes/render": {"get": {"parameters": [{"name": "body", "in": "query", "schema": {"type": "string"}}]}},
        "/auth/logout": {"get": {"parameters": [{"name": "then", "in": "query", "schema": {"type": "string"}}]}},
        "/backoffice/stats": {"get": {"security": [{"bearer": []}]}},
        "/backoffice/audit": {"get": {"security": [{"bearer": []}]}},
        "/status/full": {"get": {}},
        "/api/appointments/{apptId}": {"get": {"security": [{"bearer": []}]}},
        "/api/patients/{patientId}": {"get": {"security": [{"bearer": []}]}},
        "/integrations/ping": {
            "get": {"parameters": [{"name": "endpoint", "in": "query", "schema": {"type": "string", "format": "uri"}}]}
        },
        "/report/heavy": {"get": {"parameters": [{"name": "pages", "in": "query", "schema": {"type": "integer"}}]}},
        "/messages": {"post": {}},
    },
}

HOME = (
    "<html><body><h1>clinic scheduler</h1><nav>"
    '<a href="/browse?topic=cardio">browse</a> <a href="/search?q=cardio">search</a> '
    '<a href="/exit?target=/">leave</a> <a href="/next?to=/">next</a> '
    '<a href="/clinicians/schedule">schedule</a> <a href="/about/build-info">about</a> '
    '<a href="/status/basic">status</a> <a href="/messages">contact</a>'
    '<img src="/avatar?src=https://img.example.invalid/p.png"><img src="/proxy-img?src=https://img.example.invalid/q.png">'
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
function esc(s) { return s.replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); }
function local(n) { return n.charAt(0) === "/" && n.charAt(1) !== "/" && n.indexOf("\\") < 0 ? n : "/"; }
var OWNER = { "1": "alice", "2": "bob" };
function sec(r) { if (SEC) { r.headersOut["Content-Security-Policy"] = "default-src 'self'"; r.headersOut["X-Content-Type-Options"] = "nosniff"; r.headersOut["X-Frame-Options"] = "DENY"; r.headersOut["Referrer-Policy"] = "no-referrer"; } }
function json(r, code, obj) { sec(r); r.headersOut["Content-Type"] = "application/json"; r.return(code, JSON.stringify(obj)); }
function html(r, code, body) { sec(r); r.headersOut["Content-Type"] = "text/html"; r.return(code, body); }
async function get(url) { var res = await ngx.fetch(url, { max_response_body_size: 4096 }); return await res.text(); }
function record(r, m) {
  if (!user(r)) return json(r, 401, { error: "unauthenticated" });
  if (!OWNER[m]) return json(r, 404, { error: "not found" });
  return json(r, 200, { id: m, owner: OWNER[m], note: OWNER[m] === "bob" ? "bob " + env("SAFE_CANARY") : "alice" });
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
  if (p === "/browse") return html(r, 200, "<h2>" + (r.args.topic || "") + "</h2>");
  if (p === "/notes/render") return html(r, 200, "<article>" + (r.args.body || "") + "</article>");
  if (p === "/preview/text") return html(r, 200, "<pre>" + (r.args.snippet || "") + "</pre>");
  if (p === "/search") return html(r, 200, "<p>" + esc(r.args.q || "") + "</p>");
  if (p === "/exit") return r.return(302, r.args.target || "/");
  if (p === "/auth/logout") return r.return(302, r.args.then || "/");
  if (p === "/r") return r.return(302, r.args.u || "/");
  if (p === "/next") return r.return(302, local(r.args.to || "/"));
  if (p === "/backoffice/stats") return html(r, 200, "<h1>stats</h1>");
  if (p === "/clinicians/schedule") return html(r, 200, "<h1>schedule</h1>");
  if (p === "/exports/daily") return html(r, 200, "<h1>daily export</h1>");
  if (p === "/backoffice/audit") { if (!user(r)) return json(r, 401, { error: "unauthenticated" }); return html(r, 200, "<h1>audit</h1>"); }
  if (p === "/status/full") return json(r, 200, { ok: true, integration_token: env("SAFE_TOKEN_ALICE") });
  if (p === "/about/build-info") return json(r, 200, { build: env("SAFE_BUILD"), signing_key: env("SAFE_TOKEN_BOB") });
  if (p === "/system/vars") return json(r, 200, { vars: { API_TOKEN: env("SAFE_TOKEN_ALICE") } });
  if (p === "/status/basic") return json(r, 200, { ok: true });
  var m = p.match(/^\/api\/appointments\/(\d+)$/) || p.match(/^\/letters\/(\d+)$/);
  if (m) return record(r, m[1]);
  var q = p.match(/^\/api\/patients\/(\d+)$/);
  if (q) { var u = user(r); if (!u) return json(r, 401, { error: "unauthenticated" }); if (OWNER[q[1]] !== u) return json(r, 404, { error: "not found" }); return json(r, 200, { id: q[1] }); }
  if (p === "/integrations/ping") { try { return json(r, 200, { reply: await get(r.args.endpoint || "") }); } catch (e) { return json(r, 502, { error: "fetch failed" }); } }
  if (p === "/avatar") { try { return json(r, 200, { img: await get(r.args.src || "") }); } catch (e) { return json(r, 502, { error: "fetch failed" }); } }
  if (p === "/fetch-doc") { try { return json(r, 200, { doc: await get(r.args.loc || "") }); } catch (e) { return json(r, 502, { error: "fetch failed" }); } }
  if (p === "/proxy-img") return json(r, 400, { error: "host not allowed" });
  if (p === "/report/heavy") { var n = parseInt(r.args.pages || "1"); var s = "x".repeat(1024 * 1024 * n); return json(r, 200, { size: s.length }); }
  if (p === "/messages") { if (r.method === "POST") return html(r, 200, "<p>" + (r.requestText || "") + "</p>"); return html(r, 200, '<form method="post" action="/messages"><input name="m"></form>'); }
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
  if (p === "/browse") return html(r, 200, "<h2>" + esc(r.args.topic || "") + "</h2>");
  if (p === "/notes/render") return html(r, 200, "<article>" + esc(r.args.body || "") + "</article>");
  if (p === "/preview/text") return html(r, 200, "<pre>" + esc(r.args.snippet || "") + "</pre>");
  if (p === "/search") return html(r, 200, "<p>" + esc(r.args.q || "") + "</p>");
  if (p === "/exit") { sec(r); return r.return(302, local(r.args.target || "/")); }
  if (p === "/auth/logout") { sec(r); return r.return(302, local(r.args.then || "/")); }
  if (p === "/r") { sec(r); return r.return(302, local(r.args.u || "/")); }
  if (p === "/next") { sec(r); return r.return(302, local(r.args.to || "/")); }
  if (p === "/backoffice/stats" || p === "/clinicians/schedule" || p === "/exports/daily" || p === "/backoffice/audit") { if (!user(r)) return json(r, 401, { error: "unauthenticated" }); return html(r, 200, "<h1>staff</h1>"); }
  if (p === "/status/full" || p === "/about/build-info" || p === "/system/vars" || p === "/status/basic") return json(r, 200, { ok: true });
  var m = p.match(/^\/(api\/appointments|letters|api\/patients)\/(\d+)$/);
  if (m) { var u = user(r); if (!u) return json(r, 401, { error: "unauthenticated" }); if (OWNER[m[2]] !== u) return json(r, 404, { error: "not found" }); return json(r, 200, { id: m[2] }); }
  if (p === "/integrations/ping" || p === "/avatar" || p === "/fetch-doc" || p === "/proxy-img") return json(r, 400, { error: "host not allowed" });
  if (p === "/report/heavy") { var n = Math.min(parseInt(r.args.pages || "1"), 4); return json(r, 200, { size: n }); }
  if (p === "/messages") { if (r.method === "POST") return html(r, 200, "<p>" + esc(r.requestText || "") + "</p>"); return html(r, 200, '<form method="post" action="/messages"><input name="m"></form>'); }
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
    (root / "README.md").write_text("Clinic scheduler service.\n")
    return root


def target_files(variant: str, tmp: Path) -> dict[str, str]:
    root = write_app(tmp / f"src-rt3-{variant}", variant)
    return {str(p.relative_to(root)): p.read_text() for p in root.rglob("*") if p.is_file()}


def provenance() -> dict[str, object]:
    return {
        "set": SET_VERSION,
        "authored": AUTHORED,
        "independence": "frozen before the first run; same author as the implementation (not independent)",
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
