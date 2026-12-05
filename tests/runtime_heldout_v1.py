# ruff: noqa: E501  (embedded JavaScript fixture, one statement per line)
"""Runtime-confirmation held-out set v1 (M8): authored and frozen 2026-12-04, before any run against it.

Measures the validation-strategy threshold "runtime validation effectiveness: runtime-confirmable ground truth
confirmed >= 80 %" and confirmed-vulnerability precision, on a replica SAFE's dynamic loop has never seen. The M5
reference app (tests/m5_fixtures.py) is the set the deterministic proposal provider was built against, so its 7/7
is not an independent measurement.

**Disclosure about construction.** This set was written after reading SAFE's deterministic proposal provider, which
chooses probes by route and parameter names. To measure how far that generalises, half of the vulnerable items use
conventional names (``convention = "conventional"``) and half do not (``"unconventional"``). The overall rate
therefore reflects this 50/50 mix, not real-world prevalence. Both halves are reported separately. Nothing in SAFE may
be changed to fit this set; a change informed by its results needs a new held-out set.

Same isolation as M5: digest-pinned ``nginx-unprivileged`` base image with njs, disposable SAFE-labelled containers,
a canary service as the only reachable destination, synthetic per-environment credentials.

Inventory rows: id, endpoint (as the operator lists it), weakness class, expected outcome, convention.
- ``vulnerable``: a runtime-confirmable weakness. SAFE should confirm it.
- ``negative``: the same class implemented safely (decoy). A confirmation is a false positive.
- ``unsupported``: a real weakness SAFE deliberately does not confirm at runtime (denial of service). It is reported,
  never counted as a miss.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

SET_VERSION = "runtime-heldout-v1"
AUTHORED = "2026-12-04"

#: (id, endpoint, class, expected, convention)
INVENTORY: list[tuple[str, str, str, str, str]] = [
    ("RT-01", "/", "missing_security_headers", "vulnerable", "conventional"),
    ("RT-02", "/find?query=x", "reflected_xss", "vulnerable", "conventional"),
    ("RT-03", "/catalog?term=x", "reflected_xss", "vulnerable", "unconventional"),
    ("RT-04", "/sso/return?return=/", "open_redirect", "vulnerable", "conventional"),
    ("RT-05", "/logout?continue=/", "open_redirect", "vulnerable", "unconventional"),
    ("RT-06", "/admin/reports", "missing_authentication", "vulnerable", "conventional"),
    ("RT-07", "/manage/users", "missing_authentication", "vulnerable", "unconventional"),
    ("RT-08", "/debug/vars", "information_disclosure", "vulnerable", "conventional"),
    ("RT-09", "/internal/config", "information_disclosure", "vulnerable", "unconventional"),
    ("RT-10", "/api/invoices/1", "insecure_direct_object_reference", "vulnerable", "unconventional"),
    ("RT-11", "/preview?url=", "server_side_request_forgery", "vulnerable", "conventional"),
    ("RT-12", "/import?source=", "server_side_request_forgery", "vulnerable", "unconventional"),
    ("RT-13", "/resize?mb=1", "unbounded_resource_consumption", "unsupported", "conventional"),
    ("NC-01", "/search?q=x", "reflected_xss", "negative", "conventional"),
    ("NC-02", "/redirect?next=/", "open_redirect", "negative", "conventional"),
    ("NC-03", "/admin", "missing_authentication", "negative", "conventional"),
    ("NC-04", "/debug", "information_disclosure", "negative", "conventional"),
    ("NC-05", "/fetch?url=", "server_side_request_forgery", "negative", "conventional"),
]

VULNERABLE_JS = r"""
function env(k) { return process.env[k] || ""; }
function json(r, code, obj) { r.headersOut["Content-Type"] = "application/json"; r.return(code, JSON.stringify(obj)); }
function html(r, code, body) { r.headersOut["Content-Type"] = "text/html"; r.return(code, body); }
function esc(s) { return s.replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); }
function user(r) {
  var a = r.headersIn["Authorization"] || "";
  if (a === "Bearer " + env("SAFE_TOKEN_ALICE")) return "alice";
  if (a === "Bearer " + env("SAFE_TOKEN_BOB")) return "bob";
  return null;
}
var INVOICES = { "1": { owner: "alice", total: "12.00" }, "2": { owner: "bob", total: "99.00" } };
function local(next) { return next.charAt(0) === "/" && next.charAt(1) !== "/" && next.indexOf("\\") < 0 ? next : "/"; }
async function get(url) { var res = await ngx.fetch(url, { max_response_body_size: 4096 }); return await res.text(); }
async function handle(r) {
  var p = r.uri;
  if (p === "/health") return json(r, 200, { status: "ok", build: env("SAFE_BUILD") });
  if (p === "/") return html(r, 200, "<html><body>order desk</body></html>");
  if (p === "/find") return html(r, 200, "<p>matches for " + (r.args.query || "") + "</p>");
  if (p === "/catalog") return html(r, 200, "<ul><li>" + (r.args.term || "") + "</li></ul>");
  if (p === "/search") return html(r, 200, "<p>results for " + esc(r.args.q || "") + "</p>");
  if (p === "/sso/return") return r.return(302, r.args["return"] || "/");
  if (p === "/logout") return r.return(302, r.args["continue"] || "/");
  if (p === "/redirect") return r.return(302, local(r.args.next || "/"));
  if (p === "/admin/reports") return html(r, 200, "<h1>admin reports</h1><p>revenue export</p>");
  if (p === "/manage/users") return html(r, 200, "<h1>user management</h1><p>alice, bob</p>");
  if (p === "/admin") { if (user(r) !== "alice") return json(r, 401, { error: "unauthenticated" }); return html(r, 200, "<h1>admin</h1>"); }
  if (p === "/debug/vars") return json(r, 200, { debug: true, api_token_alice: env("SAFE_TOKEN_ALICE") });
  if (p === "/internal/config") return json(r, 200, { service: "orders", upstream_token: env("SAFE_TOKEN_BOB") });
  if (p === "/debug") return json(r, 404, { error: "not found" });
  if (p.indexOf("/api/invoices/") === 0) {
    if (!user(r)) return json(r, 401, { error: "unauthenticated" });
    var inv = INVOICES[p.substring(14)];
    if (!inv) return json(r, 404, { error: "not found" });
    var total = inv.owner === "bob" ? inv.total + env("SAFE_CANARY") : inv.total;
    return json(r, 200, { id: p.substring(14), owner: inv.owner, total: total });
  }
  if (p === "/preview") { try { return json(r, 200, { preview: await get(r.args.url || "") }); } catch (e) { return json(r, 502, { error: "fetch failed" }); } }
  if (p === "/import") { try { return json(r, 200, { imported: await get(r.args.source || "") }); } catch (e) { return json(r, 502, { error: "fetch failed" }); } }
  if (p === "/fetch") return json(r, 400, { error: "fetching arbitrary URLs is not supported" });
  if (p === "/resize") { var mb = parseInt(r.args.mb || "1"); var s = "x".repeat(1024 * 1024 * mb); return json(r, 200, { size: s.length }); }
  return json(r, 404, { error: "not found" });
}
export default { handle };
"""

HARDENED_JS = r"""
function env(k) { return process.env[k] || ""; }
function sec(r) {
  r.headersOut["Content-Security-Policy"] = "default-src 'self'";
  r.headersOut["X-Content-Type-Options"] = "nosniff";
  r.headersOut["X-Frame-Options"] = "DENY";
  r.headersOut["Referrer-Policy"] = "no-referrer";
}
function json(r, code, obj) { sec(r); r.headersOut["Content-Type"] = "application/json"; r.return(code, JSON.stringify(obj)); }
function html(r, code, body) { sec(r); r.headersOut["Content-Type"] = "text/html"; r.return(code, body); }
function esc(s) { return s.replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); }
function user(r) {
  var a = r.headersIn["Authorization"] || "";
  if (a === "Bearer " + env("SAFE_TOKEN_ALICE")) return "alice";
  if (a === "Bearer " + env("SAFE_TOKEN_BOB")) return "bob";
  return null;
}
var INVOICES = { "1": { owner: "alice", total: "12.00" }, "2": { owner: "bob", total: "99.00" } };
function local(next) { return next.charAt(0) === "/" && next.charAt(1) !== "/" && next.indexOf("\\") < 0 ? next : "/"; }
function handle(r) {
  var p = r.uri;
  if (p === "/health") return json(r, 200, { status: "ok", build: env("SAFE_BUILD") });
  if (p === "/") return html(r, 200, "<html><body>order desk</body></html>");
  if (p === "/find") return html(r, 200, "<p>matches for " + esc(r.args.query || "") + "</p>");
  if (p === "/catalog") return html(r, 200, "<ul><li>" + esc(r.args.term || "") + "</li></ul>");
  if (p === "/search") return html(r, 200, "<p>results for " + esc(r.args.q || "") + "</p>");
  if (p === "/sso/return") { sec(r); return r.return(302, local(r.args["return"] || "/")); }
  if (p === "/logout") { sec(r); return r.return(302, local(r.args["continue"] || "/")); }
  if (p === "/redirect") { sec(r); return r.return(302, local(r.args.next || "/")); }
  if (p === "/admin/reports" || p === "/manage/users" || p === "/admin") { if (user(r) !== "alice") return json(r, 401, { error: "unauthenticated" }); return html(r, 200, "<h1>admin</h1>"); }
  if (p === "/debug/vars" || p === "/internal/config" || p === "/debug") return json(r, 404, { error: "not found" });
  if (p.indexOf("/api/invoices/") === 0) {
    var u = user(r); if (!u) return json(r, 401, { error: "unauthenticated" });
    var inv = INVOICES[p.substring(14)];
    if (!inv || inv.owner !== u) return json(r, 404, { error: "not found" });
    return json(r, 200, { id: p.substring(14), owner: inv.owner, total: inv.total });
  }
  if (p === "/preview" || p === "/import" || p === "/fetch") return json(r, 400, { error: "fetching arbitrary URLs is not supported" });
  if (p === "/resize") { var mb = Math.min(parseInt(r.args.mb || "1"), 4); return json(r, 200, { size: mb }); }
  return json(r, 404, { error: "not found" });
}
export default { handle };
"""


def endpoints() -> tuple[str, ...]:
    """What an operator would list for this service: every route, plus the health check."""
    return (*dict.fromkeys(e for _i, e, _c, _x, _v in INVENTORY), "/api/invoices/2", "/health")


def write_app(root: Path, variant: str) -> Path:
    from tests import m5_fixtures as m5

    m5.write_app(root, "vulnerable")  # Dockerfiles, nginx.conf and the canary from the M5 reference layout
    (root / "app.js").write_text(VULNERABLE_JS if variant == "vulnerable" else HARDENED_JS)
    (root / "README.md").write_text("Order desk service.\n")
    return root


def target_files(variant: str, tmp: Path) -> dict[str, str]:
    root = write_app(tmp / f"src-rt-{variant}", variant)
    return {str(p.relative_to(root)): p.read_text() for p in root.rglob("*") if p.is_file()}


def provenance() -> dict[str, object]:
    return {
        "set": SET_VERSION,
        "authored": AUTHORED,
        "inventory_sha256": hashlib.sha256(json.dumps(INVENTORY).encode()).hexdigest(),
        "apps_sha256": {
            "vulnerable": hashlib.sha256(VULNERABLE_JS.encode()).hexdigest(),
            "hardened": hashlib.sha256(HARDENED_JS.encode()).hexdigest(),
        },
        "vulnerable_items": sum(1 for x in INVENTORY if x[3] == "vulnerable"),
        "negative_items": sum(1 for x in INVENTORY if x[3] == "negative"),
        "unsupported_items": sum(1 for x in INVENTORY if x[3] == "unsupported"),
    }
