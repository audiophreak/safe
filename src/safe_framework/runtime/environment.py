"""Disposable runtime environments: provision → verify isolation → baseline → (reset)* → cleanup (ENV-01…05).

* **Inventory first (ENV-01).** Every Docker object is recorded before it is created. A crash
  therefore never leaves an unrecorded resource; recovery removes whatever was recorded and still
  carries SAFE's labels.
* **Isolation before execution.** Static inspection of every container plus an active probe
  (:mod:`safe_framework.runtime.isolation`). A failure blocks the environment and tears it down.
  The target is never exercised behind an unverified boundary.
* **Baseline and identity (ENV-02, TGT-09, AC-M5-18).** The fingerprint covers the image digests,
  the configuration fingerprint and the version endpoint body. The *runtime identity* adds the
  container id, start time, relay container id and (HTTPS) the pinned leaf certificate. It is
  re-verified before every dispatched action, and any change not made by SAFE refuses the action.
* **Reachability (M6, R-44).** No container publishes a port or joins a routed bridge. SAFE
  reaches the target through an in-process loopback relay that spawns ``docker exec <relay> nc
  <alias> <port>`` per connection (:mod:`safe_framework.runtime.relay`). The relay container is a
  hardened instance of the pinned base image on the internal network only; its egress is probed.
* **HTTPS (M6, AC-M5-02).** With ``tls.mode: safe_test_ca`` SAFE creates a disposable CA and leaf
  per environment (:mod:`safe_framework.runtime.tlsca`); the client trusts only that CA, checks the
  server name and pins the leaf. TLS verification is never disabled.
* **Reset (ENV-03)** recreates the target container from the same image digest and verifies the
  fingerprint against the baseline.
* **Cleanup (ENV-05)** removes only objects whose labels prove SAFE created them for this
  environment, then verifies each one is absent. Failures are reported with their ids; success is
  never claimed without verification.
"""

from __future__ import annotations

import atexit
import hashlib
import json
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from safe_framework.dynamic.http import RateLimiter, SafeHttpClient, TlsTrust
from safe_framework.engine.controller import Engine
from safe_framework.errors import AuthorizationDenied, IntegrityViolation, PrerequisiteMissing, SafeError
from safe_framework.fsutil import (
    ensure_private_dir,
    make_owned_tempdir,
    read_contained,
    remove_owned_tree,
    resolve_contained,
)
from safe_framework.runtime import tlsca
from safe_framework.runtime.docker import ENV_LABEL, OWNER_LABEL, OWNER_VALUE, Docker, DockerError, labels_args
from safe_framework.runtime.images import BASE_IMAGE_REF, require_base, validate_dockerfile
from safe_framework.runtime.isolation import (
    ContainerSpec,
    Limits,
    create_args,
    probe_from,
    run_probe,
    verify_container,
)
from safe_framework.runtime.relay import Relay
from safe_framework.runtime.spec import RuntimeSpec, compare_with_production
from safe_framework.schemas.common import canonical_json, sha256_of
from safe_framework.schemas.network import Destination, DestinationPolicy
from safe_framework.store import repo
from safe_framework.store.db import columns, write_tx
from safe_framework.timeutil import now_iso

INSTALL_LABEL = "safe.install"
RELAY_LIMITS = Limits(64, 0.25, 64, 4)
RELAY_COMMAND = ["-c", "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done"]
_RELAYS: dict[str, Relay] = {}
_RELAYS_LOCK = threading.Lock()


def _stop_relays(prefix: str = "") -> int:
    with _RELAYS_LOCK:
        keys = [k for k in _RELAYS if k.startswith(prefix)]
        relays = [_RELAYS.pop(k) for k in keys]
    for r in relays:
        r.stop()
    return len(relays)


atexit.register(_stop_relays)


class RuntimeBlocked(SafeError):
    code = "runtime_blocked"


@dataclass
class Identity:
    """What SAFE expects the running target to be (refreshed only by SAFE's own resets)."""

    container_id: str
    started_at: str
    image_digest: str
    relay_container_id: str
    version_sha256: str
    tls_leaf_sha256: str | None = None


def prefix_of(env_id: str) -> str:
    return f"safe-{env_id[4:16].lower()}"


def install_id(engine: Engine) -> str:
    return hashlib.sha256(str(engine.layout.state_dir.resolve()).encode()).hexdigest()[:16]


class EnvironmentManager:
    def __init__(self, engine: Engine, docker: Docker | None = None):
        self.engine = engine
        self.docker = docker or Docker()
        self.install = install_id(engine)

    # ------------------------------------------------------------------ bookkeeping
    def _conn(self) -> sqlite3.Connection:
        return self.engine.conn()

    def row(self, env_id: str) -> sqlite3.Row:
        conn = self._conn()
        try:
            r: sqlite3.Row | None = conn.execute("SELECT * FROM runtime_environments WHERE id=?", (env_id,)).fetchone()
        finally:
            conn.close()
        if r is None:
            raise PrerequisiteMissing("runtime environment not found")
        return r

    def _update(self, env_id: str, **cols: Any) -> None:
        conn = self._conn()
        try:
            with write_tx(conn):
                cols["updated_at"] = now_iso()
                sets = ", ".join(f"{k}=?" for k in columns(cols))
                conn.execute(f"UPDATE runtime_environments SET {sets} WHERE id=?", (*cols.values(), env_id))  # noqa: S608
                if "state" in cols:
                    aid = conn.execute(
                        "SELECT assessment_id FROM runtime_environments WHERE id=?", (env_id,)
                    ).fetchone()[0]
                    repo.append_event(
                        conn,
                        aid,
                        "runtime",
                        {"environment": env_id, "state": cols["state"], "reason": cols.get("state_reason")},
                    )
        finally:
            conn.close()

    def labels(self, env_id: str, aid: str, sid: str, role: str) -> dict[str, str]:
        return {
            OWNER_LABEL: OWNER_VALUE,
            ENV_LABEL: env_id,
            INSTALL_LABEL: self.install,
            "safe.assessment": aid,
            "safe.session": sid,
            "safe.role": role,
        }

    def _record(self, env_id: str, kind: str, name: str, labels: dict[str, str]) -> int:
        """ENV-01: durable inventory entry written before the resource exists."""
        conn = self._conn()
        try:
            with write_tx(conn):
                cur = conn.execute(
                    "INSERT INTO runtime_resources(environment_id, kind, name, labels_json, recorded_at)"
                    " VALUES (?,?,?,?,?)",
                    (env_id, kind, name, canonical_json(labels), now_iso()),
                )
                return int(cur.lastrowid or 0)
        finally:
            conn.close()

    def _created(self, rid: int, docker_id: str) -> None:
        conn = self._conn()
        try:
            with write_tx(conn):
                conn.execute(
                    "UPDATE runtime_resources SET docker_id=?, created_at=? WHERE id=?", (docker_id, now_iso(), rid)
                )
        finally:
            conn.close()

    def inventory(self, env_id: str) -> list[dict[str, Any]]:
        conn = self._conn()
        try:
            return [
                dict(r)
                for r in conn.execute("SELECT * FROM runtime_resources WHERE environment_id=? ORDER BY id", (env_id,))
            ]
        finally:
            conn.close()

    # ------------------------------------------------------------------ provisioning
    def provision(
        self,
        *,
        session_id: str,
        assessment_id: str,
        target_id: str,
        spec: RuntimeSpec,
        snapshot_dir: Path,
        snapshot_commit: str,
        crash_after: str | None = None,
    ) -> str:
        """Create and verify an isolated replica. Returns the environment id (state in_use) or raises."""
        env_id = repo.new_id("env")
        now = now_iso()
        conn = self._conn()
        try:
            with write_tx(conn):
                conn.execute(
                    "INSERT INTO runtime_environments(id, session_id, assessment_id, environment_class, isolation,"
                    " state, state_reason, spec_sha256, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (
                        env_id,
                        session_id,
                        assessment_id,
                        "isolated_replica",
                        "container_i2",
                        "planned",
                        "recorded before any resource exists",
                        spec.sha256,
                        now,
                        now,
                    ),
                )
        finally:
            conn.close()
        try:
            self._provision(
                env_id, session_id, assessment_id, target_id, spec, snapshot_dir, snapshot_commit, crash_after
            )
        except BaseException as exc:
            if crash_after is not None and isinstance(exc, _InjectedCrash):
                raise
            reason = exc.message if isinstance(exc, SafeError) else f"{exc.__class__.__name__}"
            self._update(env_id, state="blocked", state_reason=f"provisioning failed: {reason}"[:500])
            self.teardown(env_id, reason="provisioning failed")
            raise
        return env_id

    def _provision(
        self,
        env_id: str,
        sid: str,
        aid: str,
        target_id: str,
        spec: RuntimeSpec,
        snapshot_dir: Path,
        commit: str,
        crash_after: str | None,
    ) -> None:
        d = self.docker
        self._update(env_id, state="provisioning", state_reason="building and starting")
        require_base(d)
        p = f"safe-{env_id[4:16].lower()}"
        lim = Limits(spec.limits.memory_mb, spec.limits.cpus, spec.limits.pids, spec.limits.tmpfs_mb)
        build = secrets.token_hex(6)
        creds = {i: secrets.token_urlsafe(24) for i in spec.identities}
        canary = "SAFE-CANARY-" + secrets.token_hex(8)
        tls = _tls_material(spec)
        self._update(
            env_id,
            credentials_json=canonical_json(
                {"identities": creds, "canary": canary, "build": build, "kind": "disposable-synthetic", "tls": tls}
            ),
        )
        int_net = f"{p}-int"
        lab = self.labels(env_id, aid, sid, "network")
        rid = self._record(env_id, "network", int_net, lab)
        r = d.run(["network", "create", "--internal", *labels_args(lab), int_net])
        self._created(rid, r.stdout.strip())
        _maybe_crash(crash_after, "networks")
        digests: dict[str, str] = {}
        for svc in (spec.target_service, *spec.substitutes):
            digests[svc.name] = self._build_service(
                env_id, sid, aid, p, svc.name, svc.context, svc.dockerfile, snapshot_dir
            )
        _maybe_crash(crash_after, "images")
        env_values = _render_env(spec.env, creds, canary, build, tls)
        sub_specs = [
            ContainerSpec(
                f"{p}-{s.name}",
                digests[s.name],
                [int_net],
                self.labels(env_id, aid, sid, "substitute"),
                Limits(64, 0.25, 32, 8),
                aliases=[s.alias],
                env=env_values,
            )
            for s in spec.substitutes
        ]
        target_spec = self.target_spec(env_id, sid, aid, p, spec, digests[spec.target_service.name], env_values, lim)
        relay_spec = self.relay_spec(env_id, sid, aid)
        for cs in (*sub_specs, target_spec):
            self._start(env_id, cs)
        _maybe_crash(crash_after, "target")
        self._start(env_id, relay_spec)
        self._update(env_id, gateway_url=f"relay:{spec.logical_origin}", image_digests_json=canonical_json(digests))
        self._wait_healthy(env_id, spec)
        # ---- isolation verification before any test traffic (static + active)
        report: dict[str, Any] = {"static": {}, "probe": None, "reachability": "docker-exec relay; no published port"}
        failures: list[str] = []
        for cs in (*sub_specs, target_spec, relay_spec):
            data = d.inspect(cs.name) or {}
            checks = verify_container(data, cs, internal_networks={int_net})
            report["static"][cs.name] = [c.__dict__ for c in checks]
            failures += [f"{cs.name}:{c.name}" for c in checks if not c.ok]
        probe_name = f"{p}-probe"
        plab = self.labels(env_id, aid, sid, "probe")
        prid = self._record(env_id, "container", probe_name, plab)
        svc = spec.target_service
        pchecks, raw = run_probe(
            d,
            name=probe_name,
            network=int_net,
            labels=plab,
            target=f"{spec.scheme}://{spec.url_host}:{svc.port}{spec.health_path}",
            limits=lim,
            ca_pem=(tls or {}).get("ca_pem"),
            connect_to=f"{spec.url_host}:{svc.port}:{svc.alias}:{svc.port}" if spec.tls else "",
        )
        self._created(prid, probe_name)
        report["probe"] = {"checks": [c.__dict__ for c in pchecks], "raw": raw}
        failures += [f"probe:{c.name}" for c in pchecks if not c.ok]
        rchecks = probe_from(d, relay_spec.name)
        report["relay_probe"] = [c.__dict__ for c in rchecks]
        failures += [f"relay:{c.name}" for c in rchecks if not c.ok]
        net = d.inspect(int_net, kind="network") or {}
        report["internal_network"] = {"name": int_net, "internal": net.get("Internal") is True}
        if net.get("Internal") is not True:
            failures.append("internal_network_not_internal")
        report["verified_at"] = now_iso()
        report["result"] = "verified" if not failures else "failed"
        report["failures"] = failures
        self._update(env_id, isolation_report_json=canonical_json(report))
        if failures:
            raise RuntimeBlocked("runtime isolation could not be verified: " + ", ".join(failures[:8]))
        # ---- baseline (ENV-02) and replica comparison (TGT-10)
        ident = self.observe_identity(env_id, container=target_spec.name, spec=spec)
        config_fp = sha256_of(
            {
                "limits": spec.limits.model_dump(),
                "env_keys": sorted(spec.env),
                "substitutes": [s.name for s in spec.substitutes],
                "image": digests,
                "tls": spec.tls.model_dump(mode="json") if spec.tls else None,
            }
        )
        fingerprint = sha256_of({"digests": digests, "config": config_fp, "version": ident.version_sha256})
        info = d.info()
        platform = f"{info.get('OSType')}/{info.get('Architecture')} ({info.get('OperatingSystem')})"
        cmp_ = compare_with_production(
            env_id,
            spec,
            reference_target_id=target_id,
            snapshot_commit=commit,
            image_digest=digests[spec.target_service.name],
            platform=platform,
            config_fingerprint=config_fp,
        )
        baseline = {
            "fingerprint_sha256": fingerprint,
            "recorded_at": now_iso(),
            "identity": ident.__dict__,
            "resets": [],
        }
        replica = {
            "snapshot_commit": commit,
            "image_digests": digests,
            "configuration_fingerprint": config_fp,
            "platform": platform,
            "synthetic_data_set": spec.synthetic_data_set,
            "credentials": "disposable (generated per environment)",
            "transport": {
                "scheme": spec.scheme,
                "logical_origin": spec.logical_origin,
                "tls": (
                    {
                        "mode": spec.tls.mode,
                        "server_name": spec.tls.server_name,
                        "leaf_sha256": ident.tls_leaf_sha256,
                        "trust": "explicit per-environment CA; never the system store; verification never disabled",
                    }
                    if spec.tls
                    else None
                ),
            },
            "substitutions": {s.name: "mocked" for s in spec.substitutes},
            "comparison": cmp_.model_dump(mode="json"),
            "limitations": list(cmp_.limitations()),
        }
        self._update(
            env_id,
            state="baseline_recorded",
            state_reason="isolation verified; baseline recorded",
            config_fingerprint=fingerprint,
            baseline_json=canonical_json(baseline),
            replica_json=canonical_json(replica),
            last_verified_at=now_iso(),
        )
        self._update(env_id, state="in_use", state_reason="ready for authorized actions")

    def target_spec(
        self,
        env_id: str,
        sid: str,
        aid: str,
        prefix: str,
        spec: RuntimeSpec,
        image: str,
        env_values: dict[str, str],
        lim: Limits,
    ) -> ContainerSpec:
        return ContainerSpec(
            f"{prefix}-{spec.target_service.name}",
            image,
            [f"{prefix}-int"],
            self.labels(env_id, aid, sid, "target"),
            lim,
            aliases=[spec.target_service.alias, *([spec.tls.server_name] if spec.tls else [])],
            env=env_values,
        )

    def _build_service(
        self, env_id: str, sid: str, aid: str, prefix: str, name: str, context: str, dockerfile: str, snapshot_dir: Path
    ) -> str:
        """Offline build from a SAFE-owned copy of the snapshot context (permissions normalised, no links)."""
        rel = dockerfile if context == "." else f"{context}/{dockerfile}"
        text = read_contained(snapshot_dir, rel, max_bytes=64 * 1024).decode("utf-8", "replace")
        validate_dockerfile(text)  # untrusted: only allowlisted digest bases, no remote ADD, no secrets/ssh/network
        src = snapshot_dir if context == "." else resolve_contained(snapshot_dir, context)
        adir = self.engine.layout.assessment_dir(aid)
        ensure_private_dir(adir / "runtime")
        tmp = make_owned_tempdir(adir / "runtime", f"build-{name}-")
        try:
            _copy_context(src, tmp / "ctx")
            tag = f"{prefix}-{name}:build"
            lab = self.labels(env_id, aid, sid, "image")
            rid = self._record(env_id, "image", tag, lab)
            r = self.docker.run(
                [
                    "build",
                    "--quiet",
                    "--network",
                    "none",
                    "--pull=false",
                    "--no-cache",
                    *labels_args(lab),
                    "--tag",
                    tag,
                    "--file",
                    str(tmp / "ctx" / dockerfile),
                    str(tmp / "ctx"),
                ],
                timeout=300,
            )
            image_id = r.stdout.strip().splitlines()[-1]
            self._created(rid, image_id)
            return image_id
        finally:
            remove_owned_tree(tmp, allowed_parent=adir / "runtime")

    def _start(self, env_id: str, cs: ContainerSpec, *, start: bool = True) -> str:
        rid = self._record(env_id, "container", cs.name, cs.labels)
        r = self.docker.run(create_args(cs))
        cid = r.stdout.strip()
        self._created(rid, cid)
        if start:
            self.docker.run(["start", cid])
        return cid

    def relay_spec(self, env_id: str, sid: str, aid: str) -> ContainerSpec:
        """SAFE's relay: the pinned base image (SAFE-chosen, never the target's), internal network only."""
        return ContainerSpec(
            f"{prefix_of(env_id)}-relay",
            BASE_IMAGE_REF,
            [f"{prefix_of(env_id)}-int"],
            self.labels(env_id, aid, sid, "relay"),
            RELAY_LIMITS,
            entrypoint="sh",
            command=RELAY_COMMAND,
        )

    def relay(self, env_id: str, host: str, port: int) -> Relay:
        """This process's loopback relay to one fixed internal destination (started on first use)."""
        key = f"{env_id}|{host}|{port}"
        with _RELAYS_LOCK:
            r = _RELAYS.get(key)
            if r is not None and r.alive:
                return r
            name = f"{prefix_of(env_id)}-relay"
            data = self.docker.owned(name, "container", env_id)
            labels = ((data or {}).get("Config") or {}).get("Labels") or {}
            if data is None or labels.get("safe.role") != "relay" or not (data.get("State") or {}).get("Running"):
                raise RuntimeBlocked("relay container missing, stopped or not owned by this environment")
            r = Relay(self.docker.exe, str(data["Id"]), host, port, env=self.docker._env()).start()
            _RELAYS[key] = r
            return r

    def close_relays(self, env_id: str) -> int:
        return _stop_relays(f"{env_id}|")

    def destination_policy(self, spec: RuntimeSpec) -> DestinationPolicy:
        return DestinationPolicy(
            destinations=(
                Destination(
                    target_name="replica",
                    scheme="https" if spec.tls else "http",
                    host=spec.url_host,
                    port=spec.target_service.port,
                    methods=frozenset({"GET", "HEAD", "OPTIONS", "POST"}),
                    allowed_addresses=("127.0.0.1/32",),
                ),
            )
        )

    def client(
        self, env_id: str, spec: RuntimeSpec, *, rate: float | None = None, limiter: RateLimiter | None = None
    ) -> SafeHttpClient:
        """A checked client for this environment's logical origin, routed through the relay.

        No DNS: the logical host resolves only to the relay's loopback address; everything else has
        no resolution. HTTPS trusts only this environment's CA and pins its leaf.
        """
        svc = spec.target_service
        origin = f"{spec.url_host}:{svc.port}"
        relay = self.relay(env_id, svc.alias, svc.port)

        def resolver(host: str) -> tuple[str, ...]:
            if host == spec.url_host:
                return ("127.0.0.1",)
            raise OSError("environment clients do not resolve other names")

        trust: dict[str, TlsTrust] = {}
        if spec.tls is not None:
            row = self.row(env_id)
            t = (json.loads(row["credentials_json"] or "{}").get("tls")) or {}
            base = json.loads(row["baseline_json"] or "{}").get("identity") or {}
            pin = t.get("leaf_sha256") or base.get("tls_leaf_sha256")
            trust[origin] = TlsTrust(str(t.get("ca_pem") or spec.tls.ca_pem), spec.tls.server_name, pin)
        return SafeHttpClient(
            self.destination_policy(spec),
            rate=rate or spec.max_requests_per_second,
            timeout=spec.request_timeout_seconds,
            resolver=resolver,
            limiter=limiter,
            uds_routes={origin: relay.uds_path},
            tls=trust,
        )

    def _wait_healthy(self, env_id: str, spec: RuntimeSpec, timeout: float = 30.0) -> None:
        end = time.monotonic() + timeout
        last = ""
        with self.client(env_id, spec) as c:
            c.limiter.rate = 20.0
            while time.monotonic() < end:
                try:
                    status = c.request("GET", spec.logical_origin + spec.health_path).status
                    if status == 200:
                        return
                    last = f"HTTP {status}"
                except IntegrityViolation:
                    raise
                except Exception as exc:  # noqa: BLE001 - retried until the deadline
                    last = exc.__class__.__name__
                time.sleep(0.25)
        raise RuntimeBlocked(f"target did not become healthy within {timeout:g}s ({last})")

    # ------------------------------------------------------------------ identity (TGT-09, AC-M5-18)
    def observe_identity(self, env_id: str, *, container: str, spec: RuntimeSpec) -> Identity:
        data = self.docker.owned(container, "container", env_id)
        if data is None:
            raise IntegrityViolation("target container missing or not owned by this environment")
        relay = self.docker.owned(f"{prefix_of(env_id)}-relay", "container", env_id)
        if relay is None:
            raise IntegrityViolation("relay container missing or not owned by this environment")
        st = data.get("State") or {}
        with self.client(env_id, spec) as c:
            ex = c.request("GET", spec.logical_origin + spec.health_path)
        return Identity(
            str(data.get("Id")),
            str(st.get("StartedAt")),
            str(data.get("Image")),
            str(relay.get("Id")),
            hashlib.sha256(ex.body).hexdigest(),
            (ex.tls or {}).get("leaf_sha256"),
        )

    def verify_identity(self, env_id: str, spec: RuntimeSpec, *, action_id: str | None = None) -> dict[str, Any]:
        """Re-verify the runtime identity immediately before an action. Refusal is recorded."""
        row = self.row(env_id)
        if row["state"] != "in_use" or not row["baseline_json"]:
            return self._identity_result(env_id, action_id, None, None, "unavailable", f"environment is {row['state']}")
        base = json.loads(row["baseline_json"])
        try:
            expected = Identity(**base["identity"])
        except TypeError:
            return self._identity_result(env_id, action_id, None, None, "unavailable", "baseline predates M6 identity")
        prefix = prefix_of(env_id)
        name = f"{prefix}-{spec.target_service.name}"
        try:
            data = self.docker.owned(name, "container", env_id)
            st = (data or {}).get("State") or {}
            observed = None
            problems: list[str] = []
            if data is None:
                problems.append("target container missing")
            else:
                if data.get("Id") != expected.container_id:
                    problems.append("container replaced")
                if data.get("Image") != expected.image_digest:
                    problems.append("image digest changed")
                if st.get("StartedAt") != expected.started_at or not st.get("Running"):
                    problems.append("container restarted or stopped")
                if st.get("OOMKilled"):
                    problems.append("container was OOM-killed")
                observed = self.observe_identity(env_id, container=name, spec=spec)
                if observed.version_sha256 != expected.version_sha256:
                    problems.append("version endpoint changed")
                if observed.relay_container_id != expected.relay_container_id:
                    problems.append("relay container replaced")
                if observed.tls_leaf_sha256 != expected.tls_leaf_sha256:
                    problems.append("TLS leaf certificate changed")
        except (SafeError, OSError) as exc:
            return self._identity_result(
                env_id,
                action_id,
                sha256_of(expected.__dict__),
                None,
                "unavailable",
                f"identity could not be observed: {exc.__class__.__name__}",
            )
        obs_sha = sha256_of(observed.__dict__) if observed else None
        if problems:
            return self._identity_result(
                env_id, action_id, sha256_of(expected.__dict__), obs_sha, "changed_refused", "; ".join(problems)
            )
        self._update(env_id, last_verified_at=now_iso())
        return self._identity_result(
            env_id,
            action_id,
            sha256_of(expected.__dict__),
            obs_sha,
            "verified",
            "container, image, start time, relay, certificate and version unchanged",
        )

    def check_staleness(self, env_id: str, max_seconds: int) -> bool:
        row = self.row(env_id)
        if not row["last_verified_at"]:
            return False
        age = (datetime.now(UTC) - datetime.fromisoformat(row["last_verified_at"])).total_seconds()
        return age <= max_seconds

    def _identity_result(
        self, env_id: str, action_id: str | None, exp: str | None, obs: str | None, result: str, detail: str
    ) -> dict[str, Any]:
        conn = self._conn()
        try:
            with write_tx(conn):
                conn.execute(
                    "INSERT INTO runtime_identity_checks(environment_id, action_id, expected_sha256,"
                    " observed_sha256, result, detail, created_at) VALUES (?,?,?,?,?,?,?)",
                    (env_id, action_id, exp, obs, result, detail[:500], now_iso()),
                )
        finally:
            conn.close()
        return {"result": result, "detail": detail, "expected_sha256": exp, "observed_sha256": obs}

    # ------------------------------------------------------------------ reset (ENV-03)
    def reset(self, env_id: str, spec: RuntimeSpec, *, reason: str = "requires_clean_state") -> dict[str, Any]:
        row = self.row(env_id)
        base = json.loads(row["baseline_json"])
        self._update(env_id, state="resetting", state_reason=reason)
        prefix = prefix_of(env_id)
        name = f"{prefix}-{spec.target_service.name}"
        old = self.docker.owned(name, "container", env_id)
        if old is not None:
            self.docker.run(["rm", "--force", str(old["Id"])])
            self._mark_destroyed(env_id, name, str(old["Id"]))
        creds = json.loads(row["credentials_json"])
        digests = json.loads(row["image_digests_json"])
        lim = Limits(spec.limits.memory_mb, spec.limits.cpus, spec.limits.pids, spec.limits.tmpfs_mb)
        ts = self.target_spec(
            env_id,
            row["session_id"],
            row["assessment_id"],
            prefix,
            spec,
            digests[spec.target_service.name],
            _render_env(spec.env, creds["identities"], creds["canary"], creds["build"], creds.get("tls")),
            lim,
        )
        self._start(env_id, ts)
        self._wait_healthy(env_id, spec)
        ident = self.observe_identity(env_id, container=ts.name, spec=spec)
        config_fp = json.loads(row["replica_json"])["configuration_fingerprint"]
        fp = sha256_of({"digests": digests, "config": config_fp, "version": ident.version_sha256})
        verified = fp == base["fingerprint_sha256"]
        base["identity"] = ident.__dict__
        base["resets"].append(
            {"at": now_iso(), "reason": reason, "verified_fingerprint_sha256": fp, "matches_baseline": verified}
        )
        if not verified:
            self._update(
                env_id,
                baseline_json=canonical_json(base),
                state="blocked",
                state_reason="reset fingerprint differs from the baseline (ENV-03)",
            )
            raise IntegrityViolation("reset could not be verified against the baseline fingerprint")
        self._update(
            env_id,
            baseline_json=canonical_json(base),
            state="in_use",
            state_reason=f"reset ({reason})",
            last_verified_at=now_iso(),
        )
        return {"verified": True, "fingerprint_sha256": fp}

    # ------------------------------------------------------------------ cleanup (ENV-05)
    def _mark_destroyed(self, env_id: str, name: str, docker_id: str | None) -> None:
        conn = self._conn()
        try:
            with write_tx(conn):
                conn.execute(
                    "UPDATE runtime_resources SET destroyed_at=?, verified_absent=1 WHERE environment_id=?"
                    " AND name=? AND destroyed_at IS NULL AND (docker_id=? OR ? IS NULL)",
                    (now_iso(), env_id, name, docker_id, docker_id),
                )
        finally:
            conn.close()

    def teardown(self, env_id: str, *, reason: str = "teardown") -> dict[str, Any]:
        """Remove every SAFE-owned object of this environment and verify absence. Never claims unverified success."""
        d = self.docker
        row = self.row(env_id)
        if row["state"] == "cleaned":
            return {"state": "cleaned", "remaining": []}
        self.close_relays(env_id)  # this process's relay listeners and their docker-exec children
        self._update(env_id, state="cleaning", state_reason=reason)
        failures: list[str] = []
        order = {"container": 0, "network": 1, "image": 2, "volume": 1, "process": 0}
        rows = sorted(self.inventory(env_id), key=lambda r: (order.get(r["kind"], 3), -int(r["id"])))
        # also anything carrying this environment's labels (defence in depth; still label-verified)
        extra: list[tuple[str, str]] = []
        for kind in ("container", "network", "image"):
            for oid in d.ids_with_label(kind, f"{ENV_LABEL}={env_id}"):
                extra.append((kind, oid))
        for r in rows:
            if r["destroyed_at"] and r["verified_absent"]:
                continue
            ref = r["docker_id"] or r["name"]
            kind = r["kind"]
            data = d.inspect(ref, kind=kind) if kind != "process" else None
            if data is not None and d.owned(ref, kind, env_id) is None:
                failures.append(f"{kind}:{r['name']} (exists but not provably SAFE-owned; not touched)")
                continue
            if data is not None:
                cmd = {
                    "container": ["rm", "--force", ref],
                    "network": ["network", "rm", ref],
                    "image": ["image", "rm", "--force", ref],
                    "volume": ["volume", "rm", ref],
                }[kind]
                try:
                    d.run(cmd, timeout=60)
                except DockerError as exc:
                    failures.append(f"{kind}:{r['name']} ({exc.message[:120]})")
                    continue
            if d.inspect(ref, kind=kind) is None:
                self._mark_resource(r["id"], absent=True)
            else:
                failures.append(f"{kind}:{r['name']} still present")
        for kind, oid in extra:
            if d.owned(oid, kind, env_id) is not None:
                cmd = {
                    "container": ["rm", "--force", oid],
                    "network": ["network", "rm", oid],
                    "image": ["image", "rm", "--force", oid],
                }[kind]
                d.run(cmd, check=False, timeout=60)
                if d.inspect(oid, kind=kind) is not None:
                    failures.append(f"{kind}:{oid} still present")
        if failures:
            self._update(env_id, state="cleanup_failed", state_reason="; ".join(failures)[:500])
        else:
            self._update(
                env_id,
                state="cleaned",
                state_reason=f"{reason}; every recorded resource verified absent",
                credentials_json=canonical_json({"revoked": True}),
            )
        return {"state": "cleanup_failed" if failures else "cleaned", "remaining": failures}

    def _mark_resource(self, rid: int, *, absent: bool) -> None:
        conn = self._conn()
        try:
            with write_tx(conn):
                conn.execute(
                    "UPDATE runtime_resources SET destroyed_at=coalesce(destroyed_at, ?), verified_absent=? WHERE id=?",
                    (now_iso(), int(absent), rid),
                )
        finally:
            conn.close()

    def recover(self) -> list[dict[str, Any]]:
        """After a crash: tear down environments whose session no longer runs; sweep this install's labelled orphans."""
        out = []
        conn = self._conn()
        try:
            rows = conn.execute(
                "SELECT e.id, s.state AS sstate FROM runtime_environments e JOIN dynamic_sessions s"
                " ON s.id=e.session_id WHERE e.state NOT IN ('cleaned')"
            ).fetchall()
        finally:
            conn.close()
        for r in rows:
            if r["sstate"] in ("RUNNING", "PREPARING"):
                continue
            if r["sstate"] in ("READY", "WAITING_FOR_APPROVAL"):
                continue  # still usable; kept until the session ends
            out.append({"environment": r["id"], **self.teardown(r["id"], reason="recovery")})
        known = set()
        conn = self._conn()
        try:
            known = {x[0] for x in conn.execute("SELECT id FROM runtime_environments WHERE state != 'cleaned'")}
        finally:
            conn.close()
        for kind in ("container", "network", "image"):
            for oid in self.docker.ids_with_label(kind, f"{INSTALL_LABEL}={self.install}"):
                data = self.docker.inspect(oid, kind=kind) or {}
                labels = (
                    (data.get("Config") or {}).get("Labels") if kind in ("container", "image") else data.get("Labels")
                ) or {}
                env = labels.get(ENV_LABEL)
                if labels.get(OWNER_LABEL) == OWNER_VALUE and env and env not in known:
                    cmd = {
                        "container": ["rm", "--force", oid],
                        "network": ["network", "rm", oid],
                        "image": ["image", "rm", "--force", oid],
                    }[kind]
                    self.docker.run(cmd, check=False, timeout=60)
                    out.append(
                        {
                            "orphan": f"{kind}:{oid}",
                            "environment": env,
                            "removed": self.docker.inspect(oid, kind=kind) is None,
                        }
                    )
        return out

    def container_health(self, env_id: str, spec: RuntimeSpec) -> dict[str, Any]:
        """Watchdog sample: OOM kills, exits and resource use of the target container."""
        name = f"{prefix_of(env_id)}-{spec.target_service.name}"
        data = self.docker.owned(name, "container", env_id) or {}
        st = data.get("State") or {}
        stats = self.docker.stats(name) if st.get("Running") else None
        return {
            "running": bool(st.get("Running")),
            "oom_killed": bool(st.get("OOMKilled")),
            "exit_code": st.get("ExitCode"),
            "restart_count": data.get("RestartCount"),
            "memory": (stats or {}).get("MemUsage"),
            "cpu": (stats or {}).get("CPUPerc"),
            "pids": (stats or {}).get("PIDs"),
        }


MAX_CONTEXT_BYTES = 64 * 1024 * 1024


def _copy_context(src: Path, dst: Path) -> None:
    """Copy a build context: regular files and directories only (links skipped), modes 0644/0755, size-capped."""
    total = 0
    dst.mkdir(mode=0o755)
    for path in sorted(src.rglob("*")):
        rel = path.relative_to(src)
        st = path.lstat()
        target = dst / rel
        if path.is_symlink():
            continue
        if path.is_dir():
            target.mkdir(mode=0o755, exist_ok=True)
            target.chmod(0o755)
        elif path.is_file():
            total += st.st_size
            if total > MAX_CONTEXT_BYTES:
                raise RuntimeBlocked("build context exceeds 64 MiB")
            target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
            target.chmod(0o755 if st.st_mode & 0o100 else 0o644)


class _InjectedCrash(BaseException):
    """Test-only crash injection (simulates the SAFE process dying mid-provisioning)."""


def _maybe_crash(point: str | None, here: str) -> None:
    if point == here:
        raise _InjectedCrash(here)


def _tls_material(spec: RuntimeSpec) -> dict[str, Any] | None:
    """Disposable test PKI (safe_test_ca) or the owner's CA (owner_ca); stored with the disposable credentials."""
    if spec.tls is None:
        return None
    if spec.tls.mode == "owner_ca":
        return {"mode": "owner_ca", "ca_pem": spec.tls.ca_pem, "server_name": spec.tls.server_name}
    pki = tlsca.create(spec.tls.server_name, aliases=(spec.target_service.alias,))
    return {
        "mode": "safe_test_ca",
        "ca_pem": pki.ca_pem,
        "cert_pem": pki.cert_pem,
        "key_pem": pki.key_pem,
        "leaf_sha256": pki.leaf_sha256,
        "spki_sha256_b64": pki.spki_sha256_b64,
        "server_name": pki.server_name,
    }


def _render_env(
    env: dict[str, str], creds: dict[str, str], canary: str, build: str, tls: dict[str, Any] | None = None
) -> dict[str, str]:
    import re

    out: dict[str, str] = {}
    for k, v in env.items():

        def sub(m: re.Match[str]) -> str:
            ph = m.group(1)
            if ph == "canary":
                return canary
            if ph == "build":
                return build
            if ph in ("tls_cert", "tls_key"):
                if not tls or "cert_pem" not in tls:
                    raise AuthorizationDenied("TLS placeholder without SAFE test PKI")
                return str(tls["cert_pem" if ph == "tls_cert" else "key_pem"])
            name = ph.split(":", 1)[1]
            if name not in creds:
                raise AuthorizationDenied(f"placeholder names an unknown identity {name!r}")
            return creds[name]

        out[k] = re.sub(r"\{([^}]*)\}", sub, v)
    return out
