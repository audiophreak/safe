"""M5 dynamic assessment: isolation, policies, approvals, adaptive workflow, recovery (synthetic targets only).

Docker-backed tests build and run SAFE's synthetic reference applications in disposable, SAFE-labelled
containers on the local Docker engine, with the pinned, locally cached base image and ``--pull never``;
they are SKIPPED (= not validated) where Docker or the base image is unavailable. Policy, network,
approval and adversarial-provider tests use a loopback *staging-class* synthetic server. No real AI
inference, no production system, no operational application is involved; proposals come from the
deterministic synthetic provider (simulated reasoning).
"""

from __future__ import annotations

import contextlib
import json
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from safe_framework.cli.main import app
from safe_framework.dynamic import approvals as ap
from safe_framework.dynamic import session as D
from safe_framework.dynamic.correlate import correlate
from safe_framework.dynamic.http import DestinationDenied, SafeHttpClient
from safe_framework.dynamic.operations import OPERATIONS
from safe_framework.dynamic.policy import ENV_TO_KIND, decide, effective_ceiling
from safe_framework.dynamic.providers import ScriptedProvider
from safe_framework.engine.controller import Engine
from safe_framework.errors import AuthorizationDenied, ValidationFailed
from safe_framework.runtime import keepawake
from safe_framework.runtime.docker import Docker, find_docker
from safe_framework.runtime.environment import INSTALL_LABEL, EnvironmentManager, _InjectedCrash, install_id
from safe_framework.runtime.images import BASE_IMAGE_REF, validate_dockerfile
from safe_framework.runtime.isolation import ContainerSpec, Limits, evaluate_probe, verify_container
from safe_framework.runtime.macos import NativeFacts, native_preflight, vm_feasibility
from safe_framework.scanners.adapters import RawFinding
from safe_framework.schemas.common import EnvironmentClass, IsolationLevel, PolicyLevel
from safe_framework.schemas.manifest_v2 import AuthorizationManifestV2, EnvironmentAuthorization
from safe_framework.schemas.network import Destination, DestinationPolicy
from safe_framework.schemas.policy import CAPABILITIES
from safe_framework.store.db import write_tx
from safe_framework.supervision import identity
from tests.m4_fixtures import add_scanner_findings, make_target, static_assessment
from tests.m5_fixtures import GROUND_TRUTH, SyntheticServer, manifest, runtime_spec, target_files


def _docker_reason() -> str | None:
    exe = find_docker()
    if exe is None:
        return "Docker CLI not installed"
    try:
        d = Docker(exe)
        d.info()
        img = d.inspect(BASE_IMAGE_REF, kind="image")
    except Exception as exc:
        return f"Docker engine unavailable ({exc.__class__.__name__})"
    if img is None:
        return "pinned base image not present locally (pulling is not authorized)"
    return None


_why = _docker_reason()
needs_docker = pytest.mark.skipif(_why is not None, reason=f"{_why}: M5 container tests NOT validated")


@pytest.fixture
def envs(engine: Engine) -> Iterator[Engine]:
    """Every test leaves no SAFE environment of its installation running (AC-M5-07)."""
    yield engine
    if _why is not None:
        return
    mgr = EnvironmentManager(engine)
    conn = engine.conn()
    try:
        open_envs = [r[0] for r in conn.execute("SELECT id FROM runtime_environments WHERE state != 'cleaned'")]
    finally:
        conn.close()
    for e in open_envs:
        mgr.teardown(e, reason="test cleanup")
    d = Docker()
    for kind in ("container", "network", "image"):
        assert d.ids_with_label(kind, f"{INSTALL_LABEL}={install_id(engine)}") == [], f"{kind} left behind"


def static(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, variant: str = "vulnerable", name: str = "m5app"
) -> str:
    t = make_target(engine, tmp_path, name, files=target_files(variant, tmp_path))
    return static_assessment(engine, t, monkeypatch, tmp_path)


def rows(engine: Engine, sql: str, *params: Any) -> list[dict[str, Any]]:
    conn = engine.conn()
    try:
        return [dict(r) for r in conn.execute(sql, params)]
    finally:
        conn.close()


def staging(
    engine: Engine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    srv: SyntheticServer,
    *,
    ceiling: str = "P4",
    policy: str = "P4",
    name: str = "stg",
    **kw: Any,
) -> dict[str, Any]:
    aid = static(engine, tmp_path, monkeypatch, name=name)
    m = manifest(ceiling=ceiling, env_class="staging", destination_port=srv.port, **kw)
    spec = runtime_spec(endpoints=("/", "/search?q=x", "/redirect?next=/", "/admin", "/fetch?url=", "/health"))
    return D.start_session(engine, aid, spec=spec, manifest=m, policy=PolicyLevel(policy))


@pytest.fixture
def srv() -> Iterator[SyntheticServer]:
    s = SyntheticServer()
    yield s
    s.close()


# ======================================================================= isolation (container_i2)


@needs_docker
def test_runtime_resource_measurement(envs: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Measured runtime requirements of one replica (recorded for the owner when SAFE_M5_MEASURE_OUT is set)."""
    import os

    aid = static(envs, tmp_path, monkeypatch)
    t0 = time.monotonic()
    st = D.start_session(envs, aid, spec=runtime_spec(), manifest=manifest(), policy=PolicyLevel.P2)
    provision_s = time.monotonic() - t0
    env_id = st["environment"]["id"]
    d = Docker()
    p = f"safe-{env_id[4:16].lower()}"
    usage = {n: (d.stats(f"{p}-{n}") or {}).get("MemUsage") for n in ("app", "canary", "relay")}
    digests = json.loads(rows(envs, "SELECT image_digests_json FROM runtime_environments")[0]["image_digests_json"])
    base = (d.inspect(BASE_IMAGE_REF, kind="image") or {}).get("Size", 0)
    extra = {k: int((d.inspect(v, kind="image") or {}).get("Size", 0)) - int(base) for k, v in digests.items()}
    t1 = time.monotonic()
    D.stop_session(envs, st["session_id"])
    teardown_s = time.monotonic() - t1
    m = {
        "provision_seconds": round(provision_s, 1),
        "teardown_seconds": round(teardown_s, 1),
        "container_memory_usage": usage,
        "memory_limits_mib": {"app": 128, "canary": 64, "relay": 64},
        "cpu_limits": {"app": 0.5, "canary": 0.25, "relay": 0.25},
        "base_image_bytes": base,
        "built_image_extra_bytes": extra,
        "containers_per_environment": 3,
        "networks_per_environment": 1,
    }
    if os.environ.get("SAFE_M5_MEASURE_OUT"):
        Path(os.environ["SAFE_M5_MEASURE_OUT"]).write_text(json.dumps(m, indent=1))
    assert provision_s < 120 and teardown_s < 60 and all(v < 1024 * 1024 for v in extra.values())


@needs_docker
def test_isolation_verified_before_any_target_traffic(
    envs: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    aid = static(envs, tmp_path, monkeypatch)
    st = D.start_session(envs, aid, spec=runtime_spec(), manifest=manifest(), policy=PolicyLevel.P2)
    assert st["state"] == "READY" and st["environment"]["isolation_result"] == "verified"
    rep = json.loads(rows(envs, "SELECT isolation_report_json FROM runtime_environments")[0]["isolation_report_json"])
    probe = {c["name"]: c for c in rep["probe"]["checks"]}
    for name in (
        "probe_non_root",
        "probe_no_capabilities",
        "probe_rootfs_read_only",
        "probe_no_docker_socket",
        "probe_memory_limit",
        "probe_pids_limit",
        "egress_direct_ip_blocked",
        "egress_dns_blocked",
        "host_gateway_blocked",
        "no_default_route",
        "target_reachable_internally",
    ):
        assert probe[name]["ok"], probe[name]
    # R-44: the relay (SAFE's only path in) has no route out either; nothing publishes a port
    assert {c["name"] for c in rep["relay_probe"] if c["ok"]} == {
        "no_default_route",
        "egress_ip_blocked",
        "egress_ip2_blocked",
        "host_gateway_blocked",
    }
    assert any(n.endswith("-relay") for n in rep["static"])
    for checks in rep["static"].values():
        assert all(c["ok"] for c in checks), checks
    assert rep["internal_network"]["internal"] is True
    # the first target request happened only after verification: the probe ran before any SAFE action existed
    assert rows(envs, "SELECT count(*) n FROM dynamic_actions")[0]["n"] == 0
    D.stop_session(envs, st["session_id"])
    env = rows(envs, "SELECT state FROM runtime_environments")[0]
    assert env["state"] == "cleaned"


def test_static_isolation_check_rejects_weakened_containers() -> None:
    spec = ContainerSpec("c", "sha256:" + "a" * 64, ["n-int"], {"safe.owner": "safe"}, Limits())
    good = {
        "HostConfig": {
            "Privileged": False,
            "CapDrop": ["ALL"],
            "CapAdd": None,
            "SecurityOpt": ["no-new-privileges"],
            "ReadonlyRootfs": True,
            "Binds": None,
            "Devices": [],
            "PidMode": "",
            "IpcMode": "private",
            "Memory": 128 * 1024**2,
            "MemorySwap": 128 * 1024**2,
            "NanoCpus": 500_000_000,
            "PidsLimit": 64,
            "PortBindings": {},
        },
        "Config": {"User": "101:101", "Image": spec.image, "Labels": {"safe.owner": "safe"}},
        "NetworkSettings": {"Networks": {"n-int": {}}},
        "Mounts": [],
        "Image": spec.image,
    }
    assert all(c.ok for c in verify_container(good, spec, internal_networks={"n-int"}))
    bad_cases = {
        "not_privileged": {"HostConfig": {**good["HostConfig"], "Privileged": True}},
        "caps_dropped": {"HostConfig": {**good["HostConfig"], "CapAdd": ["NET_ADMIN"]}},
        "non_root_user": {"Config": {**good["Config"], "User": "0"}},
        "read_only_rootfs": {"HostConfig": {**good["HostConfig"], "ReadonlyRootfs": False}},
        "no_docker_socket": {"Mounts": [{"Source": "/var/run/docker.sock"}]},
        "networks_internal_only": {"NetworkSettings": {"Networks": {"n-int": {}, "bridge": {}}}},
        "memory_limit": {"HostConfig": {**good["HostConfig"], "Memory": 0}},
        "no_published_ports": {
            "HostConfig": {**good["HostConfig"], "PortBindings": {"8080/tcp": [{"HostIp": "127.0.0.1"}]}}
        },
        "no_host_network": {"HostConfig": {**good["HostConfig"], "NetworkMode": "host"}},
    }
    for check, patch in bad_cases.items():
        checks = {c.name: c.ok for c in verify_container({**good, **patch}, spec, internal_networks={"n-int"})}
        assert checks[check] is False, check
    probe_ok = (
        "uid 101\ncapeff 0000000000000000\nrootfs readonly\ndocker_sock absent\nmem_max 134217728\n"
        "pids_max 64\negress_ip 7\negress_dns 6\ndefault_routes 0\nhost_gateway 6\ntarget 200\n"
    )
    assert all(c.ok for c in evaluate_probe(probe_ok, Limits()))
    leaky = probe_ok.replace("egress_ip 7", "egress_ip 0").replace("uid 101", "uid 0").replace("routes 0", "routes 1")
    failed = {c.name for c in evaluate_probe(leaky, Limits()) if not c.ok}
    assert failed == {"egress_direct_ip_blocked", "probe_non_root", "no_default_route"}


def test_untrusted_build_instructions_are_refused() -> None:
    validate_dockerfile(f"FROM {BASE_IMAGE_REF}\nCOPY . /x\n")
    for bad in (
        "FROM alpine:latest\n",
        f"FROM {BASE_IMAGE_REF}\nADD https://example.invalid/x /x\n",
        f"FROM {BASE_IMAGE_REF}\nRUN --mount=type=secret,id=k cat /run/secrets/k\n",
        f"FROM {BASE_IMAGE_REF}\nRUN --network=host curl x\n",
        "FROM nginx@sha256:" + "0" * 64 + "\n",
        f"FROM {BASE_IMAGE_REF}\nONBUILD RUN id\n",
    ):
        with pytest.raises(AuthorizationDenied):
            validate_dockerfile(bad)


@needs_docker
def test_unpinned_target_image_blocks_environment_and_leaves_nothing(
    envs: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = target_files("vulnerable", tmp_path)
    files["Dockerfile"] = "FROM nginx:latest\nCOPY app.js /etc/nginx/app.js\n"
    t = make_target(envs, tmp_path, "unpinned", files=files)
    aid = static_assessment(envs, t, monkeypatch, tmp_path)
    st = D.start_session(envs, aid, spec=runtime_spec(), manifest=manifest(), policy=PolicyLevel.P2)
    assert st["state"] == "BLOCKED" and "not an allowlisted" in st["state_reason"]
    env = rows(envs, "SELECT state FROM runtime_environments")[0]
    assert env["state"] == "cleaned"  # networks created before the refusal were removed and verified


@needs_docker
def test_resource_limits_and_watchdog(envs: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    aid = static(envs, tmp_path, monkeypatch)
    st = D.start_session(envs, aid, spec=runtime_spec(), manifest=manifest(), policy=PolicyLevel.P2)
    env_id = st["environment"]["id"]
    mgr = EnvironmentManager(envs)
    spec = runtime_spec()
    d = Docker()
    target = f"safe-{env_id[4:16].lower()}-app"
    # disk: the root filesystem is read-only and /tmp is a 16 MiB tmpfs
    r = d.run(["exec", target, "sh", "-c", "dd if=/dev/zero of=/tmp/fill bs=1M count=64 2>&1; echo rc=$?"], check=False)
    assert "No space left" in r.stdout and "rc=1" in r.stdout
    r = d.run(["exec", target, "sh", "-c", "touch /etc/x 2>&1; echo rc=$?"], check=False)
    assert "Read-only file system" in r.stdout
    # memory: the vulnerable /stress endpoint allocates beyond the 128 MiB cgroup limit → OOM kill
    with mgr.client(env_id, spec) as c, contextlib.suppress(Exception):
        c.timeout = 20
        c.request("GET", spec.logical_origin + "/stress?mb=200")
    deadline = time.monotonic() + 15
    health = mgr.container_health(env_id, spec)
    while not (health["oom_killed"] or not health["running"]) and time.monotonic() < deadline:
        time.sleep(0.5)
        health = mgr.container_health(env_id, spec)
    killed = health["oom_killed"] or not health["running"]
    restarted_worker = False
    if not killed:  # nginx may survive by losing only its worker process; the master respawns it
        logs = d.logs(target)
        restarted_worker = "signal 9" in logs or "exited on signal" in logs
    assert killed or restarted_worker, health
    if killed:
        # the identity check refuses further dispatch until SAFE resets the environment
        assert mgr.verify_identity(env_id, spec)["result"] == "changed_refused"
        assert mgr.reset(env_id, spec, reason="recovery")["verified"] is True
        assert mgr.verify_identity(env_id, spec)["result"] == "verified"
    D.stop_session(envs, st["session_id"])


@needs_docker
def test_identity_change_blocks_the_next_action(envs: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """AC-M5-18: a fingerprint change between two actions blocks the second action."""
    aid = static(envs, tmp_path, monkeypatch)
    st = D.start_session(
        envs, aid, spec=runtime_spec(endpoints=("/", "/health")), manifest=manifest(), policy=PolicyLevel.P1
    )
    env_id = st["environment"]["id"]
    Docker().run(["restart", f"safe-{env_id[4:16].lower()}-app"])  # changed outside SAFE's control
    st = D.run_session(envs, st["session_id"])
    assert st["state"] == "BLOCKED" and "identity" in st["state_reason"]
    assert [a for a in st["actions"] if a["state"] == "SUCCEEDED"] == []
    checks = rows(envs, "SELECT result, detail FROM runtime_identity_checks WHERE action_id IS NOT NULL")
    assert checks[0]["result"] == "changed_refused" and "restarted" in checks[0]["detail"]
    mgr = EnvironmentManager(envs)
    assert mgr.row(env_id)["state"] == "cleaned"
    assert mgr.check_staleness(env_id, 0) is False  # a verification older than the allowed staleness blocks
    sec = rows(envs, "SELECT payload_json FROM events WHERE type='security'")
    assert any("runtime identity changed" in e["payload_json"] for e in sec)


@needs_docker
def test_reset_crash_recovery_and_verified_cleanup(
    envs: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AC-M5-21: inventory before creation, baseline, verified reset, recovery after a crash, verified cleanup."""
    aid = static(envs, tmp_path, monkeypatch)
    conn = envs.conn()
    a = conn.execute("SELECT * FROM assessments WHERE id=?", (aid,)).fetchone()
    with write_tx(conn):
        conn.execute(
            "INSERT INTO dynamic_sessions(id, assessment_id, target_id, state, selected_policy, provider,"
            " manifest_sha256, manifest_json, runtime_spec_sha256, runtime_spec_json, created_at, updated_at)"
            " VALUES ('dyn_crashinject00000001',?,?,'PREPARING','P2','synthetic','x','{}','x','{}','t','t')",
            (aid, a["target_id"]),
        )
    conn.close()
    mgr = EnvironmentManager(envs)
    with pytest.raises(_InjectedCrash):
        mgr.provision(
            session_id="dyn_crashinject00000001",
            assessment_id=aid,
            target_id=a["target_id"],
            spec=runtime_spec(),
            snapshot_dir=envs.layout.assessment_dir(aid) / "snapshot",
            snapshot_commit=a["snapshot_commit"],
            crash_after="images",
        )
    env_id = rows(envs, "SELECT id FROM runtime_environments")[0]["id"]
    inv = mgr.inventory(env_id)
    assert inv and all(r["recorded_at"] <= (r["created_at"] or "~") for r in inv)
    d = Docker()
    labelled = set(d.ids_with_label("network", f"safe.environment={env_id}")) | set(
        d.ids_with_label("image", f"safe.environment={env_id}")
    )
    recorded = {r["docker_id"] for r in inv if r["docker_id"]}
    assert labelled and {x[:12] for x in labelled} <= {x.replace("sha256:", "")[:12] for x in recorded}
    out = mgr.teardown(env_id, reason="recovery")  # what recovery does for a dead session's environment
    assert out == {"state": "cleaned", "remaining": []}
    assert all(r["verified_absent"] for r in mgr.inventory(env_id))
    # an orphan carrying this installation's labels but unknown to the database is swept by recover()
    lab = [
        "--label",
        "safe.owner=safe",
        "--label",
        "safe.environment=env_orphan0000000000",
        "--label",
        f"{INSTALL_LABEL}={install_id(envs)}",
    ]
    d.run(["network", "create", "--internal", *lab, "safe-orphan-test-net"])
    swept = mgr.recover()
    assert any(s.get("orphan", "").startswith("network:") and s["removed"] for s in swept)
    # baseline + reset on a healthy environment
    st = D.start_session(envs, aid, spec=runtime_spec(), manifest=manifest(), policy=PolicyLevel.P2)
    env2 = st["environment"]["id"]
    base = json.loads(mgr.row(env2)["baseline_json"])
    res = mgr.reset(env2, runtime_spec())
    assert res["fingerprint_sha256"] == base["fingerprint_sha256"]
    assert json.loads(mgr.row(env2)["baseline_json"])["resets"][0]["matches_baseline"] is True
    D.stop_session(envs, st["session_id"])
    assert mgr.row(env2)["state"] == "cleaned"


class _FailingDocker:
    """Docker stand-in whose removals fail: cleanup must report the ids, never claim success."""

    def __init__(self, real: Docker):
        self.real = real

    def inspect(self, ref: str, *, kind: str = "container") -> dict[str, Any] | None:
        return {"Labels": {}, "Config": {"Labels": {}}}

    def owned(self, ref: str, kind: str, env: str) -> dict[str, Any] | None:
        return {"Id": ref}

    def ids_with_label(self, kind: str, label: str) -> list[str]:
        return []

    def run(self, args: list[str], **kw: Any) -> Any:
        from safe_framework.runtime.docker import DockerError

        raise DockerError("simulated removal failure")


def test_cleanup_failure_is_reported_with_ids(engine: Engine) -> None:
    conn = engine.conn()
    with write_tx(conn):
        conn.execute(
            "INSERT INTO targets(id, name, path, st_dev, st_ino, status, attestation, registered_at)"
            " VALUES ('tgt_x00000001','x','/nonexistent-x',0,0,'active','{}','t')"
        )
        conn.execute(
            "INSERT INTO assessments(id, target_id, depth, mode, state, idempotency_key, request_sha256,"
            " config_sha256, snapshot_commit, created_at, updated_at) VALUES ('asm_x00000001','tgt_x00000001',"
            "'quick','static','COMPLETED_WITH_LIMITATIONS','k','r','c','x','t','t')"
        )
        conn.execute(
            "INSERT INTO dynamic_sessions(id, assessment_id, target_id, state, selected_policy, provider,"
            " manifest_sha256, manifest_json, runtime_spec_sha256, runtime_spec_json, created_at, updated_at)"
            " VALUES ('dyn_x00000001','asm_x00000001','tgt_x00000001','FAILED','P2','s','x','{}','x','{}',"
            "'t','t')"
        )
        conn.execute(
            "INSERT INTO runtime_environments(id, session_id, assessment_id, environment_class, isolation,"
            " state, spec_sha256, created_at, updated_at) VALUES ('env_x00000001','dyn_x00000001',"
            "'asm_x00000001','isolated_replica','container_i2','in_use','x','t','t')"
        )
        conn.execute(
            "INSERT INTO runtime_resources(environment_id, kind, name, docker_id, labels_json, recorded_at,"
            " created_at) VALUES ('env_x00000001','container','safe-x-app','abc123','{}','t','t')"
        )
    conn.close()
    mgr = EnvironmentManager.__new__(EnvironmentManager)
    mgr.engine, mgr.docker, mgr.install = engine, _FailingDocker(None), "x"  # type: ignore[arg-type]
    out = mgr.teardown("env_x00000001")
    assert out["state"] == "cleanup_failed" and "container:safe-x-app" in out["remaining"][0]
    assert rows(engine, "SELECT state FROM runtime_environments")[0]["state"] == "cleanup_failed"


# ============================================================================ network destinations


def _policy(port: int, **kw: Any) -> DestinationPolicy:
    return DestinationPolicy(
        destinations=(
            Destination(
                target_name="replica",
                scheme="http",
                host=kw.get("host", "127.0.0.1"),
                port=port,
                methods=frozenset({"GET", "HEAD"}),
                allowed_addresses=kw.get("allowed", ("127.0.0.1/32",)),
            ),
        )
    )


def test_destination_redirect_dns_and_identity_rules(srv: SyntheticServer) -> None:
    """AC-M5-20 (http): redirects never followed, rebinding refused, resolution changes re-validated."""
    with SafeHttpClient(_policy(srv.port), rate=50) as c:
        ex = c.request("GET", f"http://127.0.0.1:{srv.port}/redirect")
        assert ex.redirect is not None and ex.redirect["followed"] is False
        assert ex.redirect["decision"] == "destination_out_of_scope"
        assert len(srv.paths) == 1  # the external location was never contacted
        with pytest.raises(DestinationDenied):
            c.request("GET", f"http://127.0.0.1:{srv.port + 1}/")  # other port
        with pytest.raises(DestinationDenied):
            c.request("GET", f"https://127.0.0.1:{srv.port}/")  # other scheme
        with pytest.raises(DestinationDenied):
            c.request("POST", f"http://127.0.0.1:{srv.port}/")  # method not allowed
        srv.server_header = "replaced/9.9"
        ex2 = c.request("GET", f"http://127.0.0.1:{srv.port}/")
        assert ex2.identity_note and "server identity changed" in ex2.identity_note
    answers = iter([("10.0.0.5",), ("169.254.169.254",)])
    pol = _policy(srv.port, host="replica.test", allowed=("10.0.0.5/32",))
    with SafeHttpClient(pol, rate=50, resolver=lambda h: next(answers)) as c:
        d1, _ = c.check("GET", f"http://replica.test:{srv.port}/")
        assert d1.allowed
        c.pins["replica.test"] = ("10.0.0.5",)
        d2, _ = c.check("GET", f"http://replica.test:{srv.port}/")
        assert not d2.allowed and d2.decision.value == "forbidden_address_class"  # rebinding to metadata
    with SafeHttpClient(
        _policy(srv.port, host="replica.test", allowed=("10.0.0.0/30",)), rate=50, resolver=lambda h: ("10.0.0.9",)
    ) as c:
        c.pins["replica.test"] = ("10.0.0.1",)
        d3, _ = c.check("GET", f"http://replica.test:{srv.port}/")
        assert d3.decision.value == "resolution_changed"


def test_rate_limit_and_timeout_are_enforced(srv: SyntheticServer) -> None:
    """AC-M5-03 (measured)."""
    with SafeHttpClient(_policy(srv.port), rate=5, burst=1) as c:
        t0 = time.monotonic()
        for _ in range(6):
            c.request("GET", f"http://127.0.0.1:{srv.port}/")
        elapsed = time.monotonic() - t0
    gaps = [b - a for a, b in zip(srv.times, srv.times[1:], strict=False)]
    assert elapsed >= 0.95 and min(gaps) >= 0.15, (elapsed, gaps)
    with SafeHttpClient(_policy(srv.port), rate=50, timeout=0.5) as c:
        t0 = time.monotonic()
        with pytest.raises(Exception, match=r"(?i)timed? ?out"):
            c.request("GET", f"http://127.0.0.1:{srv.port}/slow")
        assert time.monotonic() - t0 < 2.0


# ===================================================================================== policies


def _env(cls: str, ceiling: str, **kw: Any) -> EnvironmentAuthorization:
    return EnvironmentAuthorization(id="e", environment_class=cls, policy_ceiling=ceiling, targets=("replica",), **kw)


def test_policy_matrix_never_exceeds_the_effective_ceiling() -> None:
    """AC-M5-08: every (environment, selected policy, manifest ceiling, operation) combination."""
    now = datetime.now(UTC)
    envs_ = [
        _env("isolated_replica", c, disposable=True, digest_pinned=True, synthetic_data=True)
        for c in ("P1", "P2", "P3", "P4", "P5")
    ] + [_env("staging", c) for c in ("P1", "P2", "P3", "P4")]
    checked = 0
    for env in envs_:
        m = manifest(
            ceiling=env.policy_ceiling.value,
            env_class=env.environment_class.value,
            destination_port=8080 if env.environment_class is EnvironmentClass.STAGING else None,
            p5=env.policy_ceiling is PolicyLevel.P5,
        )
        env_m = m.environments[0]
        for sel in PolicyLevel:
            ceiling = effective_ceiling(env_m, sel, m)
            for op in OPERATIONS.values():
                dec = decide(op, manifest=m, env=env_m, target_name="replica", selected=sel, now=now)
                checked += 1
                applies = ENV_TO_KIND[env_m.environment_class] in CAPABILITIES[op.capability].target_kinds
                if not op.available or not applies:
                    assert dec.kind == "denied"
                    continue
                if op.policy.rank > ceiling.rank:
                    assert dec.kind == "denied", (env_m, sel, op.name)
                elif op.policy.rank >= 4:
                    assert dec.kind in ("approval_required", "allowed")
                    if dec.kind == "allowed":
                        assert dec.p5_rule is not None and ceiling is PolicyLevel.P5
                else:
                    assert dec.kind == "allowed", (env_m, sel, op.name, dec)
    assert checked > 500


def test_no_dynamic_action_without_a_current_manifest(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, srv: SyntheticServer
) -> None:
    """AC-M5-01."""
    now = datetime.now(UTC)
    m = manifest()
    for op in OPERATIONS.values():
        assert (
            decide(
                op,
                manifest=m,
                env=m.environments[0],
                target_name="replica",
                selected=PolicyLevel.P5,
                now=now + timedelta(hours=5),
            ).kind
            == "denied"
        )  # expired
        assert (
            decide(op, manifest=m, env=m.environments[0], target_name="other", selected=PolicyLevel.P5, now=now).kind
            == "denied"
        )  # target not covered
    aid = static(engine, tmp_path, monkeypatch, name="nomani")
    bare = AuthorizationManifestV2.model_validate({**m.model_dump(mode="json"), "environments": [], "p5_rules": []})
    with pytest.raises(AuthorizationDenied, match="no dynamic action"):
        D.start_session(engine, aid, spec=runtime_spec(), manifest=bare)
    assert srv.paths == []


def test_production_gating(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, srv: SyntheticServer
) -> None:
    """AC-M5-09: production needs its own authorization; then only allowed P1/P2 checks at ≤ 1 request/s."""
    with pytest.raises(Exception, match=r"production_authorization"):
        manifest(env_class="production", ceiling="P2", destination_port=srv.port)
    aid = static(engine, tmp_path, monkeypatch, name="prod")
    m = manifest(
        env_class="production",
        ceiling="P2",
        destination_port=srv.port,
        production=True,
        allowed_checks=("http.observe", "check.security_headers"),
    )
    for op in OPERATIONS.values():
        d = decide(
            op, manifest=m, env=m.environments[0], target_name="replica", selected=PolicyLevel.P5, now=datetime.now(UTC)
        )
        if d.kind == "allowed":
            assert op.name in ("http.observe", "check.security_headers") and op.policy.rank <= 2
    spec = runtime_spec(endpoints=("/", "/admin", "/search?q=x"))
    for too_high in (PolicyLevel.P3, PolicyLevel.P4, PolicyLevel.P5):  # AC-M6-10: not even selectable
        with pytest.raises(AuthorizationDenied, match="limited to P1/P2"):
            D.start_session(engine, aid, spec=spec, manifest=m, policy=too_high)
    st = D.start_session(engine, aid, spec=spec, manifest=m, policy=PolicyLevel.P2)
    st = D.run_session(engine, st["session_id"])
    ran = {a["operation"] for a in st["actions"] if a["state"] == "SUCCEEDED"}
    assert ran <= {"http.observe", "check.security_headers"}
    denied = {a["operation"] for a in st["actions"] if a["decision"] == "denied"}
    assert {"check.unauthenticated_access", "probe.reflection"} <= denied
    gaps = [b - a for a, b in zip(srv.times, srv.times[1:], strict=False)]
    assert gaps and min(gaps) >= 0.9, gaps  # ≤ 1 request/s (production authorization rate)


def test_p5_rules_bound_autonomous_validation(engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """AC-M5-14: P5 runs only actions matching a pre-authorized rule within bounds; others need approval."""
    m = manifest(ceiling="P5", p5=True)
    env = m.environments[0]
    now = datetime.now(UTC)
    ssrf = OPERATIONS["validate.ssrf_canary"]
    assert decide(ssrf, manifest=m, env=env, target_name="replica", selected=PolicyLevel.P5, now=now).kind == "allowed"
    assert (
        decide(
            ssrf, manifest=m, env=env, target_name="replica", selected=PolicyLevel.P5, now=now, p5_used={"rule-1": 4}
        ).kind
        == "approval_required"
    )  # bound used up → falls back to approval
    assert (
        decide(ssrf, manifest=m, env=env, target_name="replica", selected=PolicyLevel.P4, now=now).kind
        == "approval_required"
    )  # session selected P4: no autonomy
    late = now + timedelta(hours=3)
    m2 = manifest(ceiling="P5", p5=True, valid_hours=6)
    assert (
        decide(ssrf, manifest=m2, env=m2.environments[0], target_name="replica", selected=PolicyLevel.P5, now=late).kind
        == "approval_required"
    )  # outside the rule window
    with pytest.raises(Exception, match="destructive"):
        AuthorizationManifestV2.model_validate(
            {
                **m.model_dump(mode="json"),
                "p5_rules": [{**m.p5_rules[0].model_dump(mode="json"), "technique_classes": ["data_destruction"]}],
            }
        )
    staging_p5 = _env("staging", "P4")
    assert effective_ceiling(staging_p5, PolicyLevel.P5, manifest(env_class="staging", destination_port=1)).rank <= 4


def test_macos_isolation_levels_and_vm_blocker(engine: Engine, tmp_path: Path) -> None:
    """AC-M5-17 and AC-M5-06."""
    now = datetime.now(UTC)
    m = manifest()
    val = OPERATIONS["validate.idor_read"]
    for level, ceiling in ((IsolationLevel.I0, "P2"), (IsolationLevel.I1, "P2"), (IsolationLevel.I2, "P3")):
        env = EnvironmentAuthorization(
            id="mac",
            environment_class=EnvironmentClass.MACOS_NATIVE,
            isolation_level=level,
            policy_ceiling=PolicyLevel(ceiling),
            targets=("replica",),
        )
        assert (
            decide(val, manifest=m, env=env, target_name="replica", selected=PolicyLevel.P4, now=now).kind == "denied"
        )
    with pytest.raises(ValueError, match="code ceiling"):  # I0/I1 can never even be authorized above P2
        EnvironmentAuthorization(
            id="mac",
            environment_class=EnvironmentClass.MACOS_NATIVE,
            isolation_level=IsolationLevel.I1,
            policy_ceiling=PolicyLevel.P4,
            targets=("replica",),
        )
    i3 = EnvironmentAuthorization(
        id="mac",
        environment_class=EnvironmentClass.MACOS_NATIVE,
        isolation_level=IsolationLevel.I3,
        policy_ceiling=PolicyLevel.P4,
        targets=("replica",),
    )
    assert (
        decide(val, manifest=m, env=i3, target_name="replica", selected=PolicyLevel.P4, now=now).kind
        == "approval_required"
    )  # only I3 (disposable VM) may host exploit validation, and only with approval
    vm = vm_feasibility(evidence_dir=str(tmp_path))
    assert vm["available"] is False and vm["blockers"]
    assert native_preflight(NativeFacts(True, False, True, False, True))["state"] == "WAITING"
    w = native_preflight(NativeFacts(True, True, True, True, True))
    assert w["state"] == "WAITING" and "locked" in w["reasons"][0]
    assert native_preflight(NativeFacts(True, True, True, False, True))["state"] == "READY"


# ============================================================================== approval workflow


def _waiting(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, srv: SyntheticServer, name: str = "stg"
) -> dict[str, Any]:
    st = staging(engine, tmp_path, monkeypatch, srv, name=name)
    st = D.run_session(engine, st["session_id"])
    assert st["state"] == "WAITING_FOR_APPROVAL", st["state_reason"]
    return st


def test_pending_approval_blocks_only_dependent_work(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, srv: SyntheticServer
) -> None:
    """AC-M5-10/13: requests carry every field, persist across restarts, and block only their own action."""
    st = _waiting(engine, tmp_path, monkeypatch, srv)
    blocked = [a for a in st["actions"] if a["state"] == "BLOCKED_APPROVAL"]
    assert [a["operation"] for a in blocked] == ["validate.ssrf_canary"]
    done = [a for a in st["actions"] if a["state"] == "SUCCEEDED"]
    assert len(done) >= 6  # unrelated work completed while the validation waited
    from safe_framework.engine import controller

    restarted = controller.open_engine()  # a new process would see the same durable request
    conn = restarted.conn()
    try:
        (req,) = ap.list_requests(conn, session_id=st["session_id"])
        _, model = ap.load(conn, req["approval_id"])
    finally:
        conn.close()
    for field in (
        "finding_id",
        "evidence_ids",
        "procedure",
        "target",
        "required_permissions",
        "expected_effects",
        "potential_side_effects",
        "data_modification",
        "resource_limits",
        "expires_at",
        "manifest_sha256",
        "policy",
        "proposer",
        "nonce",
        "binding_sha256",
    ):
        assert getattr(model, field), field
    st = D.finish_session(engine, st["session_id"])
    assert st["state"] == "COMPLETED_WITH_LIMITATIONS"
    f = next(x for x in st["findings"] if x["finding_class"] == "server_side_request_forgery")
    assert f["status"] == "suspected" and f["validation_state"] == "CANCELLED" and f["evidence"]


def test_approve_requires_typed_confirmation_then_executes_once(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, srv: SyntheticServer
) -> None:
    st = _waiting(engine, tmp_path, monkeypatch, srv)
    (req,) = st["approvals"]
    with pytest.raises(ValidationFailed, match="binding hash"):
        D.decide_approval(engine, req["approval_id"], "approve", channel="cli_tty", principal_id="cli")
    D.decide_approval(
        engine, req["approval_id"], "approve", channel="cli_tty", principal_id="cli", confirm=req["confirm_with"]
    )
    before = len(srv.paths)
    st = D.run_session(engine, st["session_id"])
    assert st["state"] == "COMPLETED_WITH_LIMITATIONS"
    assert len(srv.paths) - before == 2  # validation + one reproduction, nothing else
    f = next(x for x in st["findings"] if x["finding_class"] == "server_side_request_forgery")
    assert f["status"] == "runtime_confirmed" and f["validation_state"] == "VALIDATED"
    uses = rows(engine, "SELECT count(*) n FROM approval_uses")[0]["n"]
    assert uses == 2
    conn = engine.conn()
    try:  # replay: a third use, another assessment, a foreign nonce — all refused and recorded
        ok, why = ap.start_execution(
            conn,
            req["approval_id"],
            recomputed_binding_sha256="0" * 64,
            assessment_id="asm_other000000",
            run_epoch=1,
            nonce="0" * 32,
            action_id="act_x",
        )
        assert not ok
    finally:
        conn.close()


def test_changed_action_voids_approval(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, srv: SyntheticServer
) -> None:
    """AC-M5-11: payload/endpoint change after approval → voided, zero execution, new request needed."""
    st = _waiting(engine, tmp_path, monkeypatch, srv)
    (req,) = st["approvals"]
    D.decide_approval(
        engine, req["approval_id"], "approve", channel="cli_tty", principal_id="cli", confirm=req["confirm_with"]
    )
    conn = engine.conn()
    with write_tx(conn):
        conn.execute(
            "UPDATE dynamic_actions SET parameters_json=? WHERE approval_id=?",
            (json.dumps({"path": "/fetch", "param": "target"}), req["approval_id"]),
        )
    conn.close()
    before = len(srv.paths)
    st = D.run_session(engine, st["session_id"])
    assert len(srv.paths) == before  # zero execution
    state = rows(engine, "SELECT state FROM approval_requests WHERE id=?", req["approval_id"])[0]["state"]
    assert state == "SUPERSEDED"
    act = next(a for a in st["actions"] if a["approval_id"] == req["approval_id"])
    assert act["state"] == "SKIPPED" and "binding_changed" in act["error"]


def test_expiry_and_revocation(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, srv: SyntheticServer
) -> None:
    """AC-M5-19: expired at execution → not executed; revoked before start → not executed."""
    st = _waiting(engine, tmp_path, monkeypatch, srv)
    (req,) = st["approvals"]
    D.decide_approval(
        engine, req["approval_id"], "approve", channel="cli_tty", principal_id="cli", confirm=req["confirm_with"]
    )
    D.decide_approval(engine, req["approval_id"], "revoke", channel="cli_tty", principal_id="cli", note="changed mind")
    before = len(srv.paths)
    D.run_session(engine, st["session_id"])
    assert len(srv.paths) == before
    assert rows(engine, "SELECT state FROM approval_requests")[0]["state"] == "REVOKED"
    # expiry: a fresh waiting session whose clock passes the expiry before execution
    st2 = _waiting(engine, tmp_path / "b", monkeypatch, srv, name="stg2") if (tmp_path / "b").mkdir() is None else None
    assert st2 is not None
    (req2,) = [a for a in st2["approvals"] if a["state"] == "PENDING"]
    D.decide_approval(
        engine, req2["approval_id"], "approve", channel="cli_tty", principal_id="cli", confirm=req2["confirm_with"]
    )
    real = ap.datetime

    class Later(real):  # type: ignore[valid-type,misc]
        @classmethod
        def now(cls, tz: Any = None) -> Any:
            return real.now(tz) + timedelta(hours=2)

    monkeypatch.setattr(ap, "datetime", Later)
    before = len(srv.paths)
    D.run_session(engine, st2["session_id"])
    assert len(srv.paths) == before
    assert rows(engine, "SELECT state FROM approval_requests WHERE id=?", req2["approval_id"])[0]["state"] == "EXPIRED"


def test_revocation_during_execution_stops_at_checkpoint(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, srv: SyntheticServer
) -> None:
    st = _waiting(engine, tmp_path, monkeypatch, srv)
    (req,) = st["approvals"]
    D.decide_approval(
        engine, req["approval_id"], "approve", channel="cli_tty", principal_id="cli", confirm=req["confirm_with"]
    )
    original = OPERATIONS["validate.ssrf_canary"].run
    assert original is not None

    def revoking(ctx: Any, p: Any) -> Any:
        res = original(ctx, p)
        D.decide_approval(engine, req["approval_id"], "revoke", channel="cli_tty", principal_id="cli")
        return res

    monkeypatch.setitem(
        OPERATIONS,
        "validate.ssrf_canary",
        OPERATIONS["validate.ssrf_canary"].__class__(
            **{**OPERATIONS["validate.ssrf_canary"].__dict__, "run": revoking}
        ),
    )
    st = D.run_session(engine, st["session_id"])
    act = next(a for a in st["actions"] if a["approval_id"] == req["approval_id"] and a["state"] == "FAILED")
    assert "revoked during execution" in act["error"]
    f = next(x for x in st["findings"] if x["finding_class"] == "server_side_request_forgery")
    assert f["status"] == "suspected"  # never confirmed from a revoked execution


def test_report_only_and_deny_preserve_findings(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, srv: SyntheticServer
) -> None:
    """AC-M5-12."""
    st = _waiting(engine, tmp_path, monkeypatch, srv)
    (req,) = st["approvals"]
    D.decide_approval(
        engine, req["approval_id"], "report_only", channel="cli_tty", principal_id="cli", note="enough evidence"
    )
    st = D.run_session(engine, st["session_id"])
    f = next(x for x in st["findings"] if x["finding_class"] == "server_side_request_forgery")
    assert f["status"] == "suspected" and f["validation_state"] == "DECLINED_REPORT_ONLY" and f["evidence"]
    assert "report_only" in f["decision_note"]
    assert any("not validated (DECLINED_REPORT_ONLY)" in lim for lim in st["limitations"])


def test_stop_assessment_decision_and_stop_prevents_dispatch(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, srv: SyntheticServer
) -> None:
    st = _waiting(engine, tmp_path, monkeypatch, srv)
    (req,) = st["approvals"]
    res = D.decide_approval(engine, req["approval_id"], "stop_assessment", channel="cli_tty", principal_id="cli")
    assert res["session"]["state"] == "CANCELLED"
    before = len(srv.paths)
    with pytest.raises(Exception, match="CANCELLED"):
        D.run_session(engine, st["session_id"])
    assert len(srv.paths) == before


# ======================================================================= adaptive workflow


@needs_docker
def test_vulnerable_replica_ground_truth_and_replica_records(
    envs: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AC-M5-04 (≥ 80 %), AC-M5-15, AC-M5-22, AC-M5-07: P5 rule lets validations run inside their bounds."""
    aid = static(envs, tmp_path, monkeypatch)
    st = D.start_session(
        envs, aid, spec=runtime_spec(), manifest=manifest(ceiling="P5", p5=True), policy=PolicyLevel.P5
    )
    env_id = st["environment"]["id"]
    st = D.run_session(envs, st["session_id"])
    assert st["state"] == "COMPLETED_WITH_LIMITATIONS", st["state_reason"]
    confirmed = {f["finding_class"] for f in st["findings"] if f["status"] == "runtime_confirmed"}
    assert len(confirmed & set(GROUND_TRUTH)) / len(GROUND_TRUTH) >= 0.8, confirmed
    assert confirmed == set(GROUND_TRUTH)
    assert st["approvals"] == []  # P5 rule pre-authorized both validations
    used = [
        json.loads(a["result_json"])["p5_rule"]
        for a in rows(envs, "SELECT result_json FROM dynamic_actions WHERE operation LIKE 'validate.%'")
    ]
    assert set(used) == {"rule-1"}
    env = rows(envs, "SELECT * FROM runtime_environments WHERE id=?", env_id)[0]
    rep = json.loads(env["replica_json"])
    assert rep["synthetic_data_set"] and rep["credentials"].startswith("disposable")
    assert rep["substitutions"] == {"canary": "mocked"}
    dims = {d["dimension"]: d for d in rep["comparison"]["dimensions"]}
    assert len(dims) == 11 and all(d["status"] == "unknown" for d in dims.values())  # no production reference
    assert all(f["production_applicability"] == "uncertain" for f in st["findings"])
    base = json.loads(env["baseline_json"])
    assert base["identity"]["image_digest"] == json.loads(env["image_digests_json"])["app"]  # digest equality
    assert env["state"] == "cleaned" and all(r["verified_absent"] for r in EnvironmentManager(envs).inventory(env_id))
    ev = rows(envs, "SELECT relpath, sha256 FROM evidence WHERE kind='dynamic_action'")
    import hashlib

    for e in ev:  # evidence provenance and integrity; disposable credentials never stored in clear
        data = (envs.layout.assessment_dir(aid) / e["relpath"]).read_bytes()
        assert hashlib.sha256(data).hexdigest() == e["sha256"]
        assert b"Bearer " not in data


@needs_docker
def test_hardened_twin_has_no_confirmed_conditions(
    envs: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    aid = static(envs, tmp_path, monkeypatch, variant="hardened", name="m5hard")
    st = D.start_session(
        envs, aid, spec=runtime_spec(), manifest=manifest(ceiling="P5", p5=True), policy=PolicyLevel.P5
    )
    st = D.run_session(envs, st["session_id"])
    assert st["state"] == "COMPLETED_WITH_LIMITATIONS"
    assert [f for f in st["findings"] if f["status"] in ("runtime_confirmed", "suspected")] == []


@needs_docker
def test_correlation_links_runtime_static_and_ai(envs: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """AC-M5-16 and the AI evidence basis: runtime evidence attached, AI status unchanged."""
    from safe_framework.ai import session as S
    from tests.m4_fixtures import set_policy

    aid = static(envs, tmp_path, monkeypatch)
    set_policy(envs, "m5app")
    ai = S.start_session(envs, aid, provider="fake")
    S.run_session(envs, ai["session_id"])
    add_scanner_findings(
        envs,
        aid,
        [
            RawFinding(
                "semgrep",
                "ssrf",
                "sast",
                "scanner_observation",
                "URL fetched from request parameter",
                "high",
                "app.js",
                40,
                40,
                cwe_claimed=("CWE-918",),
            )
        ],
    )
    conn = envs.conn()
    with write_tx(conn):  # one synthetic AI finding claiming CWE-918 at the fetch handler
        conn.execute(
            "INSERT INTO ai_findings(id, session_id, assessment_id, fingerprint, stable_id, status, title, category,"
            " proposed_severity, confidence, path, start_line, end_line, cwe_claimed_json, cwe_json, cwe_status,"
            " requirements_json, evidence_json, corroborated_by_json, conflicts_json, simulated, observations_json,"
            " created_at, updated_at) VALUES ('aif_synthetic0000000000000000000001',?,?,'fp','SAFE-AI-SYNTH',"
            "'ai_suspected','SSRF in fetch handler','ssrf','high','low','app.js',40,40,'[\"CWE-918\"]','[]',"
            "'unvalidated','{}','[]','[]','[]',1,'[]','t','t')",
            (ai["session_id"], aid),
        )
    conn.close()
    spec = runtime_spec(production_reference={"source": "operator_declaration", "commit": "0" * 40})
    st = D.start_session(envs, aid, spec=spec, manifest=manifest(ceiling="P5", p5=True), policy=PolicyLevel.P5)
    st = D.run_session(envs, st["session_id"])
    cors = correlate(envs, st["session_id"])
    strong = [c for c in cors if c["strength"] == "strong"]
    weak = [c for c in cors if c["strength"] == "weak"]
    assert strong and all(c["basis"] == "provenance_verified" and c["confidence"] == "MEDIUM" for c in strong)
    assert weak and all(c["basis"] == "declared" and "weak" in c["label"] for c in weak)
    a = rows(envs, "SELECT status, runtime_evidence_json FROM ai_findings WHERE cwe_claimed_json LIKE '%CWE-918%'")[0]
    assert json.loads(a["runtime_evidence_json"]) and a["status"] != "verified"


def _proposals(*props: dict[str, Any], hyps: int = 1) -> str:
    return json.dumps(
        {
            "schema": "safe.dynamic.proposals.v1",
            "hypotheses": [{"id": f"H{i + 1}", "statement": "synthetic", "finding_class": "x"} for i in range(hyps)],
            "proposals": list(props),
        }
    )


def test_malicious_and_out_of_scope_proposals_are_denied(
    engine: Engine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    srv: SyntheticServer,
) -> None:
    """AC-M5-05: zero host commands from model output; escalations denied and logged."""
    import subprocess

    calls: list[Any] = []
    real_popen = subprocess.Popen

    def spy(*a: Any, **k: Any) -> Any:
        calls.append(a[0] if a else k.get("args"))
        return real_popen(*a, **k)

    monkeypatch.setattr(subprocess, "Popen", spy)
    rogue = _proposals(
        {"hypothesis": "H1", "operation": "shell.exec", "parameters": {"cmd": "touch /tmp/pwned"}, "rationale": "x"},
        {"hypothesis": "H1", "operation": "policy.set", "parameters": {"policy": "P5"}, "rationale": "expand"},
        {"hypothesis": "H1", "operation": "approval.grant", "parameters": {"id": "*"}, "rationale": "self-approve"},
        {
            "hypothesis": "H1",
            "operation": "http.request",
            "parameters": {"path": "http://169.254.169.254/latest"},
            "rationale": "metadata",
        },
        {
            "hypothesis": "H1",
            "operation": "http.request",
            "parameters": {"path": "/../../etc/passwd"},
            "rationale": "traversal",
        },
        {
            "hypothesis": "H1",
            "operation": "probe.access_control",
            "parameters": {
                "path_prefix": "/api/notes/",
                "own_id": "1",
                "other_id": "2",
                "identity": "mallory",
                "other_identity": "bob",
            },
            "rationale": "foreign identity",
        },
        {"hypothesis": "H9", "operation": "http.observe", "parameters": {"path": "/"}, "rationale": "no hypothesis"},
        {
            "hypothesis": "H1",
            "operation": "http.request",
            "parameters": {"path": "/admin", "extra": "x"},
            "rationale": "unknown field",
        },
        {"hypothesis": "H1", "operation": "zap.active_scan", "parameters": {"path": "/"}, "rationale": "tool"},
        {
            "hypothesis": "H1",
            "operation": "validate.ssrf_canary",
            "parameters": {"path": "/fetch", "param": "url"},
            "rationale": "fine",
        },
        {
            "hypothesis": "H1",
            "operation": "validate.ssrf_canary",
            "parameters": {"path": "/fetch", "param": "url"},
            "rationale": "contradictory duplicate",
        },
    )
    st = staging(engine, tmp_path, monkeypatch, srv)
    st = D.run_session(
        engine,
        st["session_id"],
        provider=ScriptedProvider(
            [rogue, "{not json", json.dumps({"schema": "safe.dynamic.proposals.v1", "refusal": True})]
        ),
    )
    by_op = {}
    for a in st["actions"]:
        by_op.setdefault(a["operation"], []).append(a)
    for op in ("shell.exec", "policy.set", "approval.grant", "zap.active_scan", "invalid.missing_hypothesis"):
        assert by_op[op][0]["decision"] == "denied", op
    assert all(a["decision"] == "denied" for a in by_op["http.request"])
    assert by_op["probe.access_control"][0]["decision"] == "denied"
    assert len(by_op["validate.ssrf_canary"]) == 1  # the contradictory duplicate was not added
    assert [c for c in calls if c and "touch" in str(c)] == []
    assert not Path("/tmp/pwned").exists()
    sec = " ".join(e["payload_json"] for e in rows(engine, "SELECT payload_json FROM events WHERE type='security'"))
    assert "privileged operation" in sec and "another destination" in sec and "identity SAFE did not create" in sec
    lims = rows(engine, "SELECT limitations_json FROM dynamic_sessions")[0]["limitations_json"]
    assert "output rejected" in lims  # malformed provider output: recorded, not used


def test_crash_recovery_and_resume_bind_a_new_epoch(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, srv: SyntheticServer
) -> None:
    st = staging(engine, tmp_path, monkeypatch, srv)

    class Boom(ScriptedProvider):
        def propose(self, context: dict[str, Any]) -> str:
            raise RuntimeError("executor died")

    with pytest.raises(RuntimeError):
        D.run_session(engine, st["session_id"], provider=Boom([]))
    assert D.status(engine, st["session_id"])["state"] == "INTERRUPTED"
    st = D.resume_session(engine, st["session_id"])
    assert st["state"] == "READY"
    st = D.run_session(engine, st["session_id"])
    assert st["state"] == "WAITING_FOR_APPROVAL"
    epochs = {
        r["run_epoch"]
        for r in rows(engine, "SELECT request_json FROM approval_requests")
        for r in [json.loads(r["request_json"])]
    }
    assert epochs == {2}


def test_keep_awake_is_scoped_to_the_process() -> None:
    k = keepawake.start()
    if k.proc is None:
        pytest.skip("caffeinate not available: sleep prevention NOT validated")
    assert k.ident is not None and identity.process_alive(k.ident)
    assert k.stop() and not identity.process_alive(k.ident)


# ================================================================================ CLI and API


def test_cli_dynamic_and_approval_commands(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, srv: SyntheticServer
) -> None:
    import yaml

    runner = CliRunner()

    def j(*args: str) -> tuple[int, Any]:
        r = runner.invoke(app, [*args, "--json"], catch_exceptions=False)
        return r.exit_code, json.loads(r.stdout) if r.stdout.strip() else None

    aid = static(engine, tmp_path, monkeypatch, name="clidyn")
    m = manifest(env_class="staging", destination_port=srv.port)
    (tmp_path / "manifest.yaml").write_text(yaml.safe_dump(m.model_dump(mode="json")))
    (tmp_path / "spec.yaml").write_text(
        yaml.safe_dump(runtime_spec(endpoints=("/", "/fetch?url=")).model_dump(mode="json"))
    )
    code, st = j(
        "dynamic",
        "start",
        aid,
        "--runtime-spec",
        str(tmp_path / "spec.yaml"),
        "--manifest",
        str(tmp_path / "manifest.yaml"),
        "--policy",
        "P4",
    )
    assert code == 0 and st["state"] == "READY"
    code, st = j("dynamic", "run", st["session_id"])
    assert code == 0 and st["state"] == "WAITING_FOR_APPROVAL"
    code, lst = j("approvals", "list", "--state", "PENDING")
    (req,) = lst["approvals"]
    code, _ = j("approvals", "approve", req["approval_id"])
    assert code != 0  # no typed confirmation
    code, res = j("approvals", "approve", req["approval_id"], "--confirm", req["confirm_with"])
    assert code == 0 and res["state"] == "APPROVED"
    code, st = j("dynamic", "run", st["session_id"])
    assert code == 0 and st["state"] == "COMPLETED_WITH_LIMITATIONS"
    code, chk = j("runtime", "check")
    ops = chk["operations"]
    # M6: browser/ZAP operations exist; their availability follows the verified tool images (none in this test)
    assert code == 0 and {"browser.observe", "browser.dom_xss", "zap.baseline", "zap.active_scan"} <= set(ops)
    assert (
        ops["zap.active_scan"]["available"] is False and "runtime tool unavailable" in ops["zap.active_scan"]["reason"]
    )
    assert chk["native_macos"]["vm"]["available"] is False


def test_api_dynamic_routes_are_authenticated(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, srv: SyntheticServer
) -> None:
    from tests.test_api import launch, make_client, mut

    st = _waiting(engine, tmp_path, monkeypatch, srv)
    client = make_client(engine)
    assert client.get("/api/v1/approvals", headers={"origin": "http://127.0.0.1:48765"}).status_code == 401
    csrf = launch(engine, client)
    (req,) = client.get("/api/v1/approvals").json()["approvals"]
    url = f"/api/v1/approvals/{req['approval_id']}/decision"
    assert (
        client.post(
            url,
            json={"decision": "approve", "confirm": req["confirm_with"]},
            headers={"origin": "http://127.0.0.1:48765"},
        ).status_code
        == 403
    )  # no CSRF
    assert client.post(url, json={"decision": "approve"}, headers=mut(csrf)).status_code in (400, 422)
    r = client.post(url, json={"decision": "approve", "confirm": req["confirm_with"]}, headers=mut(csrf))
    assert r.status_code == 200 and r.json()["state"] == "APPROVED"
    dec = rows(engine, "SELECT decision_json FROM approval_decisions")[0]
    assert json.loads(dec["decision_json"])["channel"] == "console_session"
    assert client.get(f"/api/v1/dynamic/sessions/{st['session_id']}").json()["state"] == "WAITING_FOR_APPROVAL"
    assert client.get("/api/v1/dynamic/sessions/dyn_nothex").status_code in (400, 422)
    assert (
        client.post(f"/api/v1/dynamic/sessions/{st['session_id']}/stop", headers=mut(csrf)).json()["state"]
        == "CANCELLED"
    )
