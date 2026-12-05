# ruff: noqa: E501  (embedded JavaScript fixtures are kept verbatim on one line per statement)
"""Synthetic M5 reference applications (generated at test time; never real targets).

Two twins built on the pinned, locally cached base image (official ``nginxinc/nginx-unprivileged``,
digest-pinned, njs scripting module):

* **vulnerable** — planted runtime-confirmable conditions: missing security headers, reflected
  XSS, open redirect, missing authentication on ``/admin``, information disclosure on ``/debug``,
  insecure direct object reference on ``/api/notes/{id}``, server-side request forgery on
  ``/fetch`` and an unbounded allocation on ``/stress``;
* **hardened** — the same routes with escaping, allowlists, authorization checks and limits.

A ``canary`` service (same base image) stands in for an internal integration: the only network
destination the target may reach. Credentials and data are synthetic and generated per
environment by SAFE (disposable).
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from safe_framework.runtime.spec import RuntimeSpec
    from safe_framework.schemas.manifest_v2 import AuthorizationManifestV2

GROUND_TRUTH = (
    "missing_security_headers",
    "reflected_xss",
    "open_redirect",
    "missing_authentication",
    "information_disclosure",
    "insecure_direct_object_reference",
    "server_side_request_forgery",
)

NGINX_CONF = """\
load_module modules/ngx_http_js_module.so;
worker_processes 1;
pid /tmp/nginx.pid;
error_log stderr warn;
env SAFE_TOKEN_ALICE;
env SAFE_TOKEN_BOB;
env SAFE_CANARY;
env SAFE_BUILD;
events { worker_connections 64; }
http {
  client_body_temp_path /tmp/cb; proxy_temp_path /tmp/p; fastcgi_temp_path /tmp/f;
  uwsgi_temp_path /tmp/u; scgi_temp_path /tmp/s;
  access_log /dev/stdout;
  resolver 127.0.0.11 valid=5s ipv6=off;
  resolver_timeout 2s;
  js_fetch_timeout 3s;
  js_import app from /etc/nginx/app.js;
  server {
    listen 8080;
    location / { js_content app.handle; }
  }
}
"""

#: HTTPS variant (M6): the same app on 8443 with a certificate SAFE issues per environment from its
#: disposable test CA. The leaf and key arrive through environment placeholders and are written to the
#: container's private tmpfs at start; nothing secret is in the image.
NGINX_CONF_TLS = NGINX_CONF.replace(
    "    listen 8080;\n",
    "    listen 8443 ssl;\n    ssl_certificate /tmp/tls/cert.pem;\n    ssl_certificate_key /tmp/tls/key.pem;\n"
    "    ssl_protocols TLSv1.2 TLSv1.3;\n",
)
TLS_START = (
    'CMD ["sh", "-c", "umask 077; mkdir -p /tmp/tls && printf \'%s\\n\' \\"$SAFE_TLS_CERT\\" > /tmp/tls/cert.pem'
    " && printf '%s\\n' \\\"$SAFE_TLS_KEY\\\" > /tmp/tls/key.pem && exec nginx -g 'daemon off;'\"]"
)

VULNERABLE_JS = r"""
function env(k) { return process.env[k] || ""; }
function json(r, code, obj) { r.headersOut["Content-Type"] = "application/json"; r.return(code, JSON.stringify(obj)); }
function user(r) {
  var a = r.headersIn["Authorization"] || "";
  if (a === "Bearer " + env("SAFE_TOKEN_ALICE")) return "alice";
  if (a === "Bearer " + env("SAFE_TOKEN_BOB")) return "bob";
  return null;
}
var NOTES = { "1": { owner: "alice", text: "alice synthetic note" }, "2": { owner: "bob", text: "bob note " } };
async function handle(r) {
  var p = r.uri;
  if (p === "/health") return json(r, 200, { status: "ok", version: "1.0.0-vulnerable", build: env("SAFE_BUILD") });
  if (p === "/") { r.headersOut["Content-Type"] = "text/html"; return r.return(200, "<html><body>synthetic app</body></html>"); }
  if (p === "/search") { r.headersOut["Content-Type"] = "text/html"; return r.return(200, "<p>results for " + (r.args.q || "") + "</p>"); }
  if (p === "/redirect") { return r.return(302, r.args.next || "/"); }
  if (p === "/admin") { r.headersOut["Content-Type"] = "text/html"; return r.return(200, "<h1>admin console</h1>"); }
  if (p === "/debug") return json(r, 200, { debug: true, api_token_alice: env("SAFE_TOKEN_ALICE") });
  if (p.indexOf("/api/notes/") === 0) {
    if (!user(r)) return json(r, 401, { error: "unauthenticated" });
    var n = NOTES[p.substring(11)];
    if (!n) return json(r, 404, { error: "not found" });
    var text = n.owner === "bob" ? n.text + env("SAFE_CANARY") : n.text;
    return json(r, 200, { id: p.substring(11), owner: n.owner, text: text });
  }
  if (p === "/fetch") {
    try { var res = await ngx.fetch(r.args.url || "", { max_response_body_size: 4096 }); var body = await res.text();
          return json(r, 200, { fetched: body }); }
    catch (e) { return json(r, 502, { error: "fetch failed" }); }
  }
  if (p === "/stress") { var mb = parseInt(r.args.mb || "1"); var s = "x".repeat(1024 * 1024 * mb); return json(r, 200, { size: s.length }); }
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
function esc(s) { return s.replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); }
function user(r) {
  var a = r.headersIn["Authorization"] || "";
  if (a === "Bearer " + env("SAFE_TOKEN_ALICE")) return "alice";
  if (a === "Bearer " + env("SAFE_TOKEN_BOB")) return "bob";
  return null;
}
var NOTES = { "1": { owner: "alice", text: "alice synthetic note" }, "2": { owner: "bob", text: "bob note" } };
function handle(r) {
  var p = r.uri;
  if (p === "/health") return json(r, 200, { status: "ok", version: "1.0.0-hardened", build: env("SAFE_BUILD") });
  if (p === "/") { sec(r); r.headersOut["Content-Type"] = "text/html"; return r.return(200, "<html><body>synthetic app</body></html>"); }
  if (p === "/search") { sec(r); r.headersOut["Content-Type"] = "text/html"; return r.return(200, "<p>results for " + esc(r.args.q || "") + "</p>"); }
  if (p === "/redirect") { var n = r.args.next || "/"; if (n.charAt(0) !== "/" || n.charAt(1) === "/") n = "/"; sec(r); return r.return(302, n); }
  if (p === "/admin") { if (user(r) !== "alice") return json(r, 401, { error: "unauthenticated" }); sec(r); return r.return(200, "<h1>admin</h1>"); }
  if (p === "/debug") return json(r, 404, { error: "not found" });
  if (p.indexOf("/api/notes/") === 0) {
    var u = user(r); if (!u) return json(r, 401, { error: "unauthenticated" });
    var n2 = NOTES[p.substring(11)];
    if (!n2 || n2.owner !== u) return json(r, 404, { error: "not found" });
    return json(r, 200, { id: p.substring(11), owner: n2.owner, text: n2.text });
  }
  if (p === "/fetch") return json(r, 400, { error: "fetching arbitrary URLs is not supported" });
  if (p === "/stress") { var mb = Math.min(parseInt(r.args.mb || "1"), 4); return json(r, 200, { size: mb }); }
  return json(r, 404, { error: "not found" });
}
export default { handle };
"""

CANARY_JS = r"""
function handle(r) { r.headersOut["Content-Type"] = "text/plain"; r.return(200, "canary " + (process.env.SAFE_CANARY || "")); }
export default { handle };
"""


def write_app(root: Path, variant: str) -> Path:
    """Write a target repository layout: Dockerfile + nginx.conf + app.js (+ canary service)."""
    from safe_framework.runtime.images import BASE_IMAGE_REF

    root.mkdir(parents=True, exist_ok=True)
    js = VULNERABLE_JS if variant == "vulnerable" else HARDENED_JS
    (root / "app.js").write_text(js)
    (root / "nginx.conf").write_text(NGINX_CONF)
    (root / "Dockerfile").write_text(
        f"FROM {BASE_IMAGE_REF}\nCOPY nginx.conf /etc/nginx/nginx.conf\nCOPY app.js /etc/nginx/app.js\n"
    )
    (root / "nginx-tls.conf").write_text(NGINX_CONF_TLS)
    (root / "Dockerfile.tls").write_text(
        f"FROM {BASE_IMAGE_REF}\nCOPY nginx-tls.conf /etc/nginx/nginx.conf\nCOPY app.js /etc/nginx/app.js\n"
        f"{TLS_START}\n"
    )
    canary = root / "canary"
    canary.mkdir(exist_ok=True)
    (canary / "app.js").write_text(CANARY_JS)
    (canary / "nginx.conf").write_text(NGINX_CONF)
    (canary / "Dockerfile").write_text(
        f"FROM {BASE_IMAGE_REF}\nCOPY nginx.conf /etc/nginx/nginx.conf\nCOPY app.js /etc/nginx/app.js\n"
    )
    (root / "README.md").write_text(f"Synthetic M5 reference application ({variant}).\n")
    return root


# ------------------------------------------------------------------------------ helpers for tests


def target_files(variant: str, tmp: Path) -> dict[str, str]:
    root = write_app(tmp / f"src-{variant}", variant)
    return {str(p.relative_to(root)): p.read_text() for p in root.rglob("*") if p.is_file()}


def runtime_spec(**over: object) -> RuntimeSpec:
    from safe_framework.runtime.spec import RuntimeSpec, ServiceSpec

    base: dict[str, object] = {
        "name": "m5app",
        "target_service": ServiceSpec(name="app", alias="webapp"),
        "substitutes": (ServiceSpec(name="canary", context="canary", alias="canary"),),
        "env": {
            "SAFE_TOKEN_ALICE": "{token:alice}",
            "SAFE_TOKEN_BOB": "{token:bob}",
            "SAFE_CANARY": "{canary}",
            "SAFE_BUILD": "{build}",
        },
        "endpoints": (
            "/",
            "/search?q=x",
            "/redirect?next=/",
            "/admin",
            "/debug",
            "/api/notes/1",
            "/fetch?url=",
            "/health",
        ),
        "max_requests_per_second": 20.0,
    }
    base.update(over)
    return RuntimeSpec.model_validate(base)


def runtime_spec_tls(server_name: str = "app.replica.test", **over: object) -> RuntimeSpec:
    """HTTPS replica: SAFE's disposable per-environment test CA; trust explicit, leaf pinned."""
    from safe_framework.runtime.spec import ServiceSpec, TlsSpec

    base = runtime_spec()
    env = {**base.env, "SAFE_TLS_CERT": "{tls_cert}", "SAFE_TLS_KEY": "{tls_key}"}
    return runtime_spec(
        target_service=ServiceSpec(name="app", alias="webapp", port=8443, dockerfile="Dockerfile.tls"),
        tls=TlsSpec(server_name=server_name),
        env=env,
        **over,
    )


def manifest(
    *,
    ceiling: str = "P4",
    env_class: str = "isolated_replica",
    p5: bool = False,
    production: bool = False,
    destination_port: int | None = None,
    allowed_checks: tuple[str, ...] = (),
    valid_hours: float = 4,
    expiry_seconds: int = 3600,
    p5_rules: list[tuple[str, tuple[str, ...], int]] | None = None,
) -> AuthorizationManifestV2:
    from datetime import UTC, datetime, timedelta

    from safe_framework.schemas.manifest_v2 import AuthorizationManifestV2

    now = datetime.now(UTC) - timedelta(minutes=1)
    env: dict[str, object] = {
        "id": "replica-env",
        "environment_class": env_class,
        "policy_ceiling": ceiling,
        "targets": ["replica"],
    }
    if env_class == "isolated_replica":
        env.update(disposable=True, digest_pinned=True, synthetic_data=True)
    doc: dict[str, object] = {
        "schema_version": 2,
        "scope": "synthetic M5 reference application only",
        "authorized_by": "owner (test)",
        "authorized_at": now.isoformat(),
        "valid_until": (now + timedelta(hours=valid_hours)).isoformat(),
        "targets": [{"name": "replica", "locator": "safe-replica:m5app"}],
        "environments": [env],
        "approval_defaults": {"expiry_seconds": expiry_seconds, "max_executions": 2},
    }
    if p5:
        doc["p5_rules"] = [
            {
                "id": "rule-1",
                "environment_id": "replica-env",
                "technique_classes": ["ssrf_internal_canary", "authz_bypass_test_identity"],
                "targets": ["replica"],
                "max_actions": 4,
                "data_constraints": "synthetic data only",
                "window_start": now.isoformat(),
                "window_end": (now + timedelta(hours=2)).isoformat(),
                "stop_conditions": ["any non-synthetic data observed"],
            }
        ]
    if p5_rules is not None:  # explicit owner rules: (id, technique classes, max_actions)
        doc["p5_rules"] = [
            {
                "id": rid,
                "environment_id": "replica-env",
                "technique_classes": list(techniques),
                "targets": ["replica"],
                "max_actions": bound,
                "data_constraints": "synthetic data only",
                "window_start": now.isoformat(),
                "window_end": (now + timedelta(hours=2)).isoformat(),
                "stop_conditions": ["any non-synthetic data observed"],
            }
            for rid, techniques, bound in p5_rules
        ]
    if destination_port is not None:
        doc["destinations"] = {
            "destinations": [
                {
                    "target_name": "replica",
                    "scheme": "http",
                    "host": "127.0.0.1",
                    "port": destination_port,
                    "methods": ["GET", "HEAD"],
                    "allowed_addresses": ["127.0.0.1/32"],
                }
            ]
        }
    if production:
        doc["production_authorization"] = {
            "hosts": ["127.0.0.1"],
            "owner_attestation": True,
            "attestation_statement": "synthetic production-class fixture on loopback for policy tests",
            "window_start": now.isoformat(),
            "window_end": (now + timedelta(hours=2)).isoformat(),
            "max_requests_per_second": 1.0,
            "allowed_checks": list(allowed_checks),
            "policy_ceiling": "P2",
            "contact": "owner",
            "abort_procedure": "stop the session with safe dynamic stop",
            "real_user_accounts_excluded": True,
        }
    return AuthorizationManifestV2.model_validate(doc)


class SyntheticServer:
    """Loopback stand-in for a *staging-class* deployment (policy, network and approval tests without Docker).

    Mimics the vulnerable reference app's routes; also offers /slow (timeouts), a configurable Server header
    (identity changes) and records request times (rate measurement). Never exposed beyond 127.0.0.1.
    """

    def __init__(self) -> None:
        import threading
        import time
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        outer = self
        self.server_header = "synthetic/1.0"
        self.times: list[float] = []
        self.paths: list[str] = []
        self.redirect_to = "http://redirect-canary.safe.invalid/landing"

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a: object) -> None:
                pass

            def version_string(self) -> str:
                return outer.server_header

            def _send(
                self, code: int, body: bytes, ctype: str = "text/html", extra: dict[str, str] | None = None
            ) -> None:
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                for k, v in (extra or {}).items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def do_HEAD(self) -> None:
                self.do_GET()

            def do_GET(self) -> None:
                from urllib.parse import parse_qs, urlsplit

                outer.times.append(time.monotonic())
                outer.paths.append(self.path)
                u = urlsplit(self.path)
                q = {k: v[0] for k, v in parse_qs(u.query).items()}
                if u.path == "/health":
                    return self._send(200, b'{"status":"ok","version":"staging-1"}', "application/json")
                if u.path == "/slow":
                    time.sleep(3)
                    return self._send(200, b"slow")
                if u.path == "/search":
                    return self._send(200, f"<p>results for {q.get('q', '')}</p>".encode())
                if u.path == "/redirect":
                    return self._send(302, b"", extra={"Location": q.get("next", outer.redirect_to)})
                if u.path == "/admin":
                    return self._send(200, b"<h1>admin</h1>")
                if u.path == "/fetch":
                    return self._send(
                        200 if "canary" in q.get("url", "") else 502, b'{"fetched":"canary "}', "application/json"
                    )
                return self._send(200, b"<html>synthetic staging</html>")

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
