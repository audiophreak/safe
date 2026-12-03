"""M6 runtime: HTTPS replicas with explicit test trust, relay-only reachability (R-44), certificate pinning.

Docker-backed tests use SAFE's synthetic reference application (HTTPS variant) on the pinned base image;
they are SKIPPED (= not validated) where Docker or the base image is unavailable. TLS unit tests use a
loopback HTTPS server with a disposable test PKI. No real target, no system trust store change.
"""

from __future__ import annotations

import json
import ssl
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from safe_framework.dynamic import session as D
from safe_framework.dynamic.http import CertificateChanged, DestinationDenied, SafeHttpClient, TlsTrust
from safe_framework.engine.controller import Engine
from safe_framework.fsutil import atomic_write_private
from safe_framework.runtime import tlsca
from safe_framework.runtime.docker import Docker
from safe_framework.runtime.environment import EnvironmentManager, prefix_of
from safe_framework.runtime.relay import Relay
from safe_framework.schemas.common import PolicyLevel
from safe_framework.schemas.network import Destination, DestinationPolicy
from tests.m5_fixtures import manifest, runtime_spec_tls
from tests.test_m5_dynamic import envs, needs_docker, rows, static  # noqa: F401 - fixture reuse

# ============================================================================ TLS client (no Docker)


class _TlsServer:
    def __init__(self, tmp: Path, pki: tlsca.TestPKI) -> None:
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a: object) -> None:
                return

            def do_GET(self) -> None:
                body = b'{"status":"ok"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        atomic_write_private(tmp / "cert.pem", pki.cert_pem.encode())
        atomic_write_private(tmp / "key.pem", pki.key_pem.encode())
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(tmp / "cert.pem", tmp / "key.pem")
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def tls_srv(tmp_path: Path) -> Iterator[tuple[_TlsServer, tlsca.TestPKI]]:
    pki = tlsca.create("app.replica.test")
    s = _TlsServer(tmp_path, pki)
    yield s, pki
    s.close()


def _client(port: int, trust: TlsTrust | None) -> SafeHttpClient:
    pol = DestinationPolicy(
        destinations=(
            Destination(
                target_name="t",
                scheme="https",
                host="app.replica.test",
                port=8443,
                methods=frozenset({"GET"}),
                allowed_addresses=("127.0.0.1/32",),
            ),
        )
    )
    origin = "app.replica.test:8443"
    return SafeHttpClient(
        pol,
        rate=50,
        resolver=lambda h: ("127.0.0.1",) if h == "app.replica.test" else (),
        routes={origin: ("127.0.0.1", port)},
        tls={origin: trust} if trust else None,
    )


def test_https_trusts_only_the_explicit_ca_checks_the_name_and_pins_the_leaf(
    tls_srv: tuple[_TlsServer, tlsca.TestPKI],
) -> None:
    srv, pki = tls_srv
    url = "https://app.replica.test:8443/health"
    # explicit trust + pin: verified exchange with TLS evidence
    with _client(srv.port, TlsTrust(pki.ca_pem, "app.replica.test", pki.leaf_sha256)) as c:
        ex = c.request("GET", url)
    assert ex.status == 200 and ex.tls is not None
    assert ex.tls["leaf_sha256"] == pki.leaf_sha256 and ex.tls["pinned"] is True
    assert ex.tls["version"] in ("TLSv1.2", "TLSv1.3") and ex.routed_via
    # no trust configuration → HTTPS refused (never falls back to the system store or verify-off)
    with _client(srv.port, None) as c, pytest.raises(DestinationDenied, match="explicit trust"):
        c.request("GET", url)
    # another CA → the handshake fails
    other = tlsca.create("app.replica.test")
    with _client(srv.port, TlsTrust(other.ca_pem, "app.replica.test")) as c, pytest.raises(Exception) as ei:
        c.request("GET", url)
    assert "CERTIFICATE_VERIFY_FAILED" in repr(ei.value) or "certificate verify failed" in str(ei.value)
    # right CA, wrong server name (SNI/hostname check) → refused
    with _client(srv.port, TlsTrust(pki.ca_pem, "other.replica.test")) as c, pytest.raises(Exception) as ei:
        c.request("GET", url)
    assert "hostname" in str(ei.value).lower() or "verify failed" in str(ei.value).lower()
    # right CA and name but a different pinned leaf → certificate change stops the action
    with (
        _client(srv.port, TlsTrust(pki.ca_pem, "app.replica.test", "0" * 64)) as c,
        pytest.raises(CertificateChanged),
    ):
        c.request("GET", url)


def test_unpinned_trust_pins_the_first_leaf_for_the_client(tls_srv: tuple[_TlsServer, tlsca.TestPKI]) -> None:
    srv, pki = tls_srv
    with _client(srv.port, TlsTrust(pki.ca_pem, "app.replica.test")) as c:
        ex = c.request("GET", "https://app.replica.test:8443/")
        assert ex.tls and ex.tls["pinned"] is False
        assert c.observed_leaf["app.replica.test:8443"] == pki.leaf_sha256
        c.observed_leaf["app.replica.test:8443"] = "f" * 64  # simulate a later change of the server's leaf
        with pytest.raises(CertificateChanged):
            c.request("GET", "https://app.replica.test:8443/")


def test_test_pki_is_disposable_and_scoped() -> None:
    from cryptography import x509

    pki = tlsca.create("app.replica.test", aliases=("app",))
    leaf = x509.load_pem_x509_certificate(pki.cert_pem.encode())
    ca = x509.load_pem_x509_certificate(pki.ca_pem.encode())
    san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert set(san.get_values_for_type(x509.DNSName)) == {"app.replica.test", "app"}
    assert (leaf.not_valid_after_utc - leaf.not_valid_before_utc).days <= 1
    bc = ca.extensions.get_extension_for_class(x509.BasicConstraints).value
    assert bc.ca is True and bc.path_length == 0
    assert "PRIVATE KEY" not in pki.ca_pem and pki.key_pem.startswith("-----BEGIN PRIVATE KEY")


def test_relay_accepts_loopback_only_and_forwards_to_one_destination(tmp_path: Path) -> None:
    """Relay mechanics with a stand-in 'docker' that is a fixed echo (no Docker needed). Since M7 (R-48) the
    default transport is a private Unix socket admitting only this process; see tests/test_m7_relay.py."""
    import socket
    import stat
    import sys

    fake = tmp_path / "fake-docker"
    fake.write_text(
        f"#!{sys.executable}\nimport sys\nargs=sys.argv[1:]\n"
        "assert args[:3]==['exec','-i','ctr'] and args[3:]==['nc','app','8443'], args\n"
        "data=sys.stdin.buffer.read1(100)\nsys.stdout.buffer.write(b'echo:'+data)\nsys.stdout.flush()\n"
    )
    fake.chmod(0o700)
    with Relay(str(fake), "ctr", "app", 8443) as r:
        assert r.listen_port == 0 and r.uds_path
        assert stat.S_IMODE(Path(r.uds_path).parent.stat().st_mode) == 0o700
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(5)
            s.connect(r.uds_path)
            s.sendall(b"ping")
            s.shutdown(socket.SHUT_WR)
            assert s.recv(100) == b"echo:ping"
        assert r.connections == 1
        path = r.uds_path
    assert not r.alive and not Path(path).exists()


# ============================================================================ HTTPS replica (Docker)


@needs_docker
def test_https_replica_end_to_end(envs: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    """AC-M5-02: HTTPS replica, explicit per-environment trust, pinned leaf, identity, relay-only, cleanup."""
    aid = static(envs, tmp_path, monkeypatch)
    spec = runtime_spec_tls()
    st = D.start_session(envs, aid, spec=spec, manifest=manifest(), policy=PolicyLevel.P2)
    assert st["state"] == "READY", st.get("state_reason")
    env_id = st["environment"]["id"]
    env = rows(envs, "SELECT * FROM runtime_environments")[0]
    rep = json.loads(env["isolation_report_json"])
    assert rep["result"] == "verified"
    probe = {c["name"]: c for c in rep["probe"]["checks"]}
    assert probe["target_reachable_internally"]["ok"]  # over HTTPS, trusting only the environment CA
    replica = json.loads(env["replica_json"])
    creds = json.loads(env["credentials_json"])
    assert replica["transport"]["scheme"] == "https"
    assert replica["transport"]["tls"]["leaf_sha256"] == creds["tls"]["leaf_sha256"]
    base = json.loads(env["baseline_json"])
    assert base["identity"]["tls_leaf_sha256"] == creds["tls"]["leaf_sha256"]
    # nothing publishes a port; every container is on the internal network only
    d = Docker()
    p = prefix_of(env_id)
    for name in (f"{p}-app", f"{p}-canary", f"{p}-relay"):
        data = d.inspect(name) or {}
        assert not (data.get("HostConfig") or {}).get("PortBindings")
        assert set((data.get("NetworkSettings") or {}).get("Networks") or {}) == {f"{p}-int"}
    mgr = EnvironmentManager(envs)
    assert mgr.verify_identity(env_id, spec)["result"] == "verified"
    # a client that pins a different leaf is stopped
    with mgr.client(env_id, spec) as c:
        c.tls[f"{spec.url_host}:{spec.target_service.port}"] = TlsTrust(
            creds["tls"]["ca_pem"], spec.tls.server_name if spec.tls else "", "0" * 64
        )
        with pytest.raises(CertificateChanged):
            c.request("GET", spec.logical_origin + "/health")
    # a P2 run over HTTPS records TLS evidence for every exchange
    st = D.run_session(envs, st["session_id"])
    ok = [a for a in st["actions"] if a["state"] == "SUCCEEDED"]
    assert ok, st.get("state_reason")
    ev = rows(envs, "SELECT relpath FROM evidence WHERE assessment_id=? AND kind='dynamic_action'", aid)
    exchanges = [
        x for e in ev for x in json.loads((envs.layout.assessment_dir(aid) / e["relpath"]).read_text())["exchanges"]
    ]
    assert exchanges and all((x["tls"] or {}).get("leaf_sha256") == creds["tls"]["leaf_sha256"] for x in exchanges)
    assert all(x["url"].startswith("https://app.replica.test:8443/") for x in exchanges)
    D.stop_session(envs, st["session_id"])
    assert rows(envs, "SELECT state FROM runtime_environments")[0]["state"] == "cleaned"
    assert mgr.close_relays(env_id) == 0  # teardown already closed this process's relay listeners
    assert json.loads(rows(envs, "SELECT credentials_json FROM runtime_environments")[0]["credentials_json"]) == {
        "revoked": True
    }


# ============================================================================ browser and ZAP adapters


def _tool_reason() -> str | None:
    from safe_framework.dynamic.runtime_tools import playwright_available
    from safe_framework.runtime import tools as rt
    from tests.test_m5_dynamic import _why

    if _why is not None:
        return _why
    ok, why = playwright_available()
    if not ok:
        return why
    d = Docker()
    for t in rt.TOOLS.values():
        if not d.ids_with_label("image", f"{rt.TOOL_LABEL}={t.id}"):
            return f"{t.id} image not installed (safe runtime tools install)"
    return None


_tw = _tool_reason()
needs_tools = pytest.mark.skipif(_tw is not None, reason=f"{_tw}: browser/ZAP tests NOT validated")


def use_tool_images(engine: Engine) -> None:
    """Receipts in the test's own tools directory for the machine's SAFE-labelled tool images (read-only use)."""
    from safe_framework.runtime import tools as rt

    d = Docker()
    dst = rt.tools_dir(engine.layout) / "runtime"
    dst.mkdir(parents=True, exist_ok=True)
    for t in rt.TOOLS.values():
        ids = d.ids_with_label("image", f"{rt.TOOL_LABEL}={t.id}")
        atomic_write_private(dst / f"{t.id}.json", json.dumps({"tool": t.id, "image_id": ids[0]}).encode())


def _actions(st: dict[str, object]) -> dict[str, list[dict[str, object]]]:
    out: dict[str, list[dict[str, object]]] = {}
    for a in st["actions"]:  # type: ignore[attr-defined]
        out.setdefault(a["operation"], []).append(a)
    return out


@needs_docker
@needs_tools
def test_browser_confirms_script_execution_and_stays_contained(
    envs: Engine,  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from safe_framework.runtime.spec import RuntimeToolSpec
    from tests.m5_fixtures import runtime_spec

    aid = static(envs, tmp_path, monkeypatch)
    use_tool_images(envs)
    spec = runtime_spec(endpoints=("/", "/search?q=x", "/health"), tools=RuntimeToolSpec(browser=True))
    st = D.start_session(envs, aid, spec=spec, manifest=manifest(), policy=PolicyLevel.P3)
    env_id = st["environment"]["id"]
    # direct containment check first: the page asks for an Internet address and SAFE's internal canary
    from urllib.parse import quote

    from safe_framework.dynamic.runtime_tools import ToolRuntime

    tr = ToolRuntime(EnvironmentManager(envs), env_id, spec, aid, st["session_id"])
    payload = '<img src="http://1.1.1.1/x"><img src="http://canary:8080/y"><img src="/local.png">'
    obs = tr.visit(spec.logical_origin + "/search?q=" + quote(payload))
    assert "http://1.1.1.1/x" in obs["blocked_requests"] and "http://canary:8080/y" in obs["blocked_requests"]
    assert any(r["url"].endswith("/local.png") for r in obs["requests"])
    launched = tr.launched[-1]
    assert (
        launched["removed"] is True
        and all(c["ok"] for c in launched["egress"])
        and all(c["ok"] for c in launched["static"])
    )
    # the session: browser.observe (P2) and browser.dom_xss (P3) with engine reproduction
    st = D.run_session(envs, st["session_id"])
    acts = _actions(st)
    assert [a["state"] for a in acts["browser.observe"]] == ["SUCCEEDED"]
    dom = [a for a in acts["browser.dom_xss"] if a["state"] == "SUCCEEDED"]
    assert len(dom) == 2  # proposal + engine reproduction
    f = [x for x in st["findings"] if x["finding_class"] == "reflected_xss"]
    assert f and f[0]["status"] == "runtime_confirmed"
    # every browser container was removed and verified absent; nothing is left on Docker
    res = rows(envs, "SELECT name, verified_absent FROM runtime_resources WHERE name LIKE '%-browser-%'")
    assert res and all(r["verified_absent"] == 1 for r in res)


@needs_docker
@needs_tools
def test_browser_on_hardened_twin_and_https(
    envs: Engine,  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from safe_framework.dynamic.runtime_tools import ToolRuntime
    from safe_framework.runtime.spec import RuntimeToolSpec

    aid = static(envs, tmp_path, monkeypatch, variant="hardened", name="m6hard")
    use_tool_images(envs)
    spec = runtime_spec_tls(endpoints=("/", "/search?q=x", "/health"), tools=RuntimeToolSpec(browser=True))
    st = D.start_session(envs, aid, spec=spec, manifest=manifest(), policy=PolicyLevel.P3)
    tr = ToolRuntime(EnvironmentManager(envs), st["environment"]["id"], spec, aid, st["session_id"])
    obs = tr.visit(spec.logical_origin + "/")
    assert obs["status"] == 200 and obs["tls"] and obs["tls"]["subjectName"] == "app.replica.test"
    assert obs["csp"] == "default-src 'self'"
    st = D.run_session(envs, st["session_id"])
    dom = rows(envs, "SELECT result_json FROM dynamic_actions WHERE operation='browser.dom_xss' AND state='SUCCEEDED'")
    assert dom and all(json.loads(a["result_json"])["assertion"] is False for a in dom)  # escaped: canary never runs
    assert not [x for x in st["findings"] if x["finding_class"] == "reflected_xss"]


def test_zap_plans_never_contain_active_jobs_below_active_mode() -> None:
    from safe_framework.dynamic.runtime_tools import ToolContainmentFailed, assert_plan_mode, build_zap_plan
    from tests.m5_fixtures import runtime_spec

    spec = runtime_spec()
    base = build_zap_plan(spec, "baseline", max_minutes=2, rate=5)
    types = [j["type"] for j in base["jobs"]]
    assert types == ["requestor", "spider", "passiveScan-wait", "report"]
    spider = base["jobs"][1]["parameters"]
    assert spider["postForm"] is False and spider["processForm"] is False
    active = build_zap_plan(spec, "active", max_minutes=99, rate=5)
    job = next(j for j in active["jobs"] if j["type"] == "activeScan")
    assert job["parameters"]["maxScanDurationInMins"] == 10 and job["parameters"]["threadPerHost"] == 1
    assert job["parameters"]["delayInMs"] == 200
    for bad in ("activeScan", "fuzz", "script"):
        tampered = {**base, "jobs": [*base["jobs"], {"type": bad, "parameters": {}}]}
        with pytest.raises(ToolContainmentFailed):
            assert_plan_mode(tampered, "baseline")
    with pytest.raises(ToolContainmentFailed):
        assert_plan_mode({"jobs": [{"type": "spider", "parameters": {"postForm": True}}]}, "active")
    # only the target origin is in scope
    assert base["env"]["contexts"][0]["includePaths"] == [r"http://webapp:8080(/.*)?"]


@needs_docker
def test_active_scanning_is_refused_under_passive_authorization(
    envs: Engine,  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """zap: active requested, policy P2 → zap.active_scan is denied by policy and never dispatched."""
    from safe_framework.dynamic import runtime_tools as rtm
    from safe_framework.runtime.spec import RuntimeToolSpec
    from tests.m5_fixtures import runtime_spec

    modes: list[str] = []

    def fake_zap(self: object, mode: str, **kw: object) -> dict[str, object]:
        modes.append(mode)
        return {"alerts": [], "jobs": [], "egress_checks": {}}

    monkeypatch.setattr(rtm.ToolRuntime, "zap", fake_zap)
    aid = static(envs, tmp_path, monkeypatch)
    spec = runtime_spec(endpoints=("/", "/health"), tools=RuntimeToolSpec(zap="active"))
    st = D.start_session(envs, aid, spec=spec, manifest=manifest(), policy=PolicyLevel.P2)
    st = D.run_session(envs, st["session_id"])
    acts = _actions(st)
    assert [a["state"] for a in acts["zap.baseline"]] == ["SUCCEEDED"]
    assert [a["state"] for a in acts["zap.active_scan"]] == ["DENIED"]
    assert modes == ["baseline"]
    # the manifest's environment ceiling also bounds it: P3 selected but a P2 ceiling → denied
    aid2 = static(envs, tmp_path / "b", monkeypatch, name="m6p2")
    st = D.start_session(envs, aid2, spec=spec, manifest=manifest(ceiling="P2"), policy=PolicyLevel.P2)
    st = D.run_session(envs, st["session_id"])
    assert [a["state"] for a in _actions(st)["zap.active_scan"]] == ["DENIED"]
    assert modes == ["baseline", "baseline"]


@needs_docker
@needs_tools
def test_zap_baseline_and_active_scan_in_the_isolated_replica(
    envs: Engine,  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from safe_framework.runtime.spec import RuntimeToolSpec
    from tests.m5_fixtures import runtime_spec

    aid = static(envs, tmp_path, monkeypatch)
    use_tool_images(envs)
    spec = runtime_spec(
        endpoints=("/", "/search?q=x", "/redirect?next=/", "/health"),
        tools=RuntimeToolSpec(zap="active", zap_max_minutes=2),
    )
    st = D.start_session(envs, aid, spec=spec, manifest=manifest(), policy=PolicyLevel.P3)
    st = D.run_session(envs, st["session_id"])
    acts = _actions(st)
    assert [a["state"] for a in acts["zap.baseline"]] == ["SUCCEEDED"], acts["zap.baseline"]
    assert [a["state"] for a in acts["zap.active_scan"]] == ["SUCCEEDED"], acts["zap.active_scan"]
    ev = rows(envs, "SELECT relpath FROM evidence WHERE assessment_id=? AND kind='dynamic_action'", aid)
    zaps = [json.loads((envs.layout.assessment_dir(aid) / e["relpath"]).read_text()) for e in ev]
    zaps = [z for z in zaps if z["operation"].startswith("zap.")]
    by = {z["operation"]: z["observations"]["zap"] for z in zaps}
    for rep in by.values():
        assert (
            rep["egress_checks"] == {"default_routes": "0", "egress_ip": "1"}
            or rep["egress_checks"]["default_routes"] == "0"
        )
        assert rep["zap_exit_code"] in (0, 1, 2), rep["log_tail"]
    assert "activeScan" not in by["zap.baseline"]["jobs"] and "activeScan" in by["zap.active_scan"]["jobs"]
    zap_found = [f for f in st["findings"] if f["title"].startswith("ZAP ")]
    ops = {r["id"]: r["operation"] for r in rows(envs, "SELECT id, operation FROM dynamic_actions")}
    for f in rows(envs, "SELECT status, actions_json FROM dynamic_findings WHERE title LIKE 'ZAP %'"):
        by_ops = {ops[a] for a in json.loads(f["actions_json"])}
        # a scanner alone never confirms: anything above "suspected" was reproduced by SAFE's own operations
        assert f["status"] == "suspected" or by_ops - {"zap.baseline", "zap.active_scan"}, (f, by_ops)
    classes = {f["finding_class"] for f in zap_found}
    assert "missing_security_headers" in classes
    res = rows(envs, "SELECT verified_absent FROM runtime_resources WHERE name LIKE '%-zap-%'")
    assert len(res) == 2 and all(r["verified_absent"] == 1 for r in res)


def test_browser_and_zap_are_refused_for_production(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from safe_framework.errors import AuthorizationDenied
    from safe_framework.runtime.spec import RuntimeToolSpec
    from tests.m5_fixtures import SyntheticServer, runtime_spec

    srv = SyntheticServer()
    try:
        aid = static(engine, tmp_path, monkeypatch, name="prodtools")
        m = manifest(
            env_class="production",
            ceiling="P2",
            destination_port=srv.port,
            production=True,
            allowed_checks=("http.observe",),
        )
        for tools in (RuntimeToolSpec(browser=True), RuntimeToolSpec(zap="baseline")):
            with pytest.raises(AuthorizationDenied, match="never against production"):
                D.start_session(engine, aid, spec=runtime_spec(tools=tools), manifest=m, policy=PolicyLevel.P2)
    finally:
        srv.close()
