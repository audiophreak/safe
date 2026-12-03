"""Disposable runtime environments: provision → verify isolation → baseline → (reset)* → cleanup (ENV-01…05).

* **Inventory first (ENV-01).** Every Docker object is recorded before it is created. A crash
  therefore never leaves an unrecorded resource; recovery removes whatever was recorded and still
  carries SAFE's labels.
* **Isolation before execution.** Static inspection of every container plus an active probe
  (:mod:`safe_framework.runtime.isolation`). A failure blocks the environment and tears it down.
  The target is never exercised behind an unverified boundary.
* **Baseline and identity (ENV-02, TGT-09, AC-M5-18).** The fingerprint covers the image digests,
  the configuration fingerprint and the version endpoint body. The *runtime identity* adds the
  container id, start time and gateway port. It is re-verified before every dispatched action,
  and any change not made by SAFE refuses the action.
* **Reset (ENV-03)** recreates the target container from the same image digest and verifies the
  fingerprint against the baseline.
* **Cleanup (ENV-05)** removes only objects whose labels prove SAFE created them for this
  environment, then verifies each one is absent. Failures are reported with their ids; success is
  never claimed without verification.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from safe_framework.dynamic.http import SafeHttpClient
from safe_framework.engine.controller import Engine
from safe_framework.errors import AuthorizationDenied, IntegrityViolation, PrerequisiteMissing, SafeError
from safe_framework.fsutil import (
    ensure_private_dir,
    make_owned_tempdir,
    read_contained,
    remove_owned_tree,
    resolve_contained,
)
from safe_framework.runtime.docker import ENV_LABEL, OWNER_LABEL, OWNER_VALUE, Docker, DockerError, labels_args
from safe_framework.runtime.images import BASE_IMAGE_REF, require_base, validate_dockerfile
from safe_framework.runtime.isolation import ContainerSpec, Limits, create_args, run_probe, verify_container
from safe_framework.runtime.spec import RuntimeSpec, compare_with_production
from safe_framework.schemas.common import canonical_json, sha256_of
from safe_framework.schemas.network import Destination, DestinationPolicy
from safe_framework.store import repo
from safe_framework.store.db import write_tx
from safe_framework.timeutil import now_iso

INSTALL_LABEL = "safe.install"
GATEWAY_CONF = """\
worker_processes 1;
pid /tmp/nginx.pid;
error_log stderr warn;
events { worker_connections 128; }
http {
  client_body_temp_path /tmp/cb; proxy_temp_path /tmp/p; fastcgi_temp_path /tmp/f;
  uwsgi_temp_path /tmp/u; scgi_temp_path /tmp/s;
  access_log off;
  client_max_body_size 64k;
  resolver 127.0.0.11 valid=2s ipv6=off;
  resolver_timeout 2s;
  server {
    listen 8080;
    location / {
      set $safe_upstream http://__ALIAS__:__PORT__;
      proxy_pass $safe_upstream;
      proxy_redirect off;
      proxy_connect_timeout 5s; proxy_read_timeout 15s;
    }
  }
}
"""


class RuntimeBlocked(SafeError):
    code = "runtime_blocked"


@dataclass
class Identity:
    """What SAFE expects the running target to be (refreshed only by SAFE's own resets)."""

    container_id: str
    started_at: str
    image_digest: str
    gateway_port: int
    version_sha256: str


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
                sets = ", ".join(f"{k}=?" for k in cols)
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
        self._update(
            env_id,
            credentials_json=canonical_json(
                {"identities": creds, "canary": canary, "build": build, "kind": "disposable-synthetic"}
            ),
        )
        int_net, edge_net = f"{p}-int", f"{p}-edge"
        for name, is_internal in ((int_net, True), (edge_net, False)):
            lab = self.labels(env_id, aid, sid, "network")
            rid = self._record(env_id, "network", name, lab)
            r = d.run(["network", "create", *(["--internal"] if is_internal else []), *labels_args(lab), name])
            self._created(rid, r.stdout.strip())
        _maybe_crash(crash_after, "networks")
        digests: dict[str, str] = {}
        for svc in (spec.target_service, *spec.substitutes):
            digests[svc.name] = self._build_service(
                env_id, sid, aid, p, svc.name, svc.context, svc.dockerfile, snapshot_dir
            )
        _maybe_crash(crash_after, "images")
        gw_image = self._build_gateway(env_id, sid, aid, p, spec.target_service.alias, spec.target_service.port)
        env_values = _render_env(spec.env, creds, canary, build)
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
        gw_spec = ContainerSpec(
            f"{p}-gw",
            gw_image,
            [edge_net],
            self.labels(env_id, aid, sid, "gateway"),
            Limits(64, 0.25, 32, 8),
            publish_loopback_port=8080,
        )
        for cs in (*sub_specs, target_spec):
            self._start(env_id, cs)
        _maybe_crash(crash_after, "target")
        gw_id = self._start(env_id, gw_spec, start=False)
        d.run(["network", "connect", int_net, gw_id])
        d.run(["start", gw_id])
        port = self._gateway_port(gw_id)
        self._update(env_id, gateway_url=f"http://127.0.0.1:{port}", image_digests_json=canonical_json(digests))
        self._wait_healthy(port, spec)
        # ---- isolation verification before any test traffic (static + active)
        report: dict[str, Any] = {"static": {}, "probe": None}
        failures: list[str] = []
        for cs, internal, edge in [(s, {int_net}, set()) for s in sub_specs] + [
            (target_spec, {int_net}, set()),
            (gw_spec, {int_net}, {edge_net}),
        ]:
            data = d.inspect(cs.name) or {}
            checks = verify_container(data, cs, internal_networks=internal, edge_networks=edge)
            report["static"][cs.name] = [c.__dict__ for c in checks]
            failures += [f"{cs.name}:{c.name}" for c in checks if not c.ok]
        probe_name = f"{p}-probe"
        plab = self.labels(env_id, aid, sid, "probe")
        prid = self._record(env_id, "container", probe_name, plab)
        pchecks, raw = run_probe(
            d,
            name=probe_name,
            network=int_net,
            labels=plab,
            target=f"{spec.target_service.alias}:{spec.target_service.port}",
            limits=lim,
        )
        self._created(prid, probe_name)
        report["probe"] = {"checks": [c.__dict__ for c in pchecks], "raw": raw}
        failures += [f"probe:{c.name}" for c in pchecks if not c.ok]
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
        ident = self.observe_identity(env_id, gw_port=port, container=target_spec.name, spec=spec)
        config_fp = sha256_of(
            {
                "limits": spec.limits.model_dump(),
                "env_keys": sorted(spec.env),
                "substitutes": [s.name for s in spec.substitutes],
                "image": digests,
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
            aliases=[spec.target_service.alias],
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

    def _build_gateway(self, env_id: str, sid: str, aid: str, prefix: str, alias: str, port: int) -> str:
        adir = self.engine.layout.assessment_dir(aid)
        ensure_private_dir(adir / "runtime")
        tmp = make_owned_tempdir(adir / "runtime", "gw-")
        try:
            (tmp / "nginx.conf").write_text(GATEWAY_CONF.replace("__ALIAS__", alias).replace("__PORT__", str(port)))
            (tmp / "nginx.conf").chmod(0o644)  # read by the image's unprivileged user; the directory stays private
            (tmp / "Dockerfile").write_text(f"FROM {BASE_IMAGE_REF}\nCOPY nginx.conf /etc/nginx/nginx.conf\n")
            tag = f"{prefix}-gw:build"
            lab = self.labels(env_id, aid, sid, "image")
            rid = self._record(env_id, "image", tag, lab)
            r = self.docker.run(
                ["build", "--quiet", "--network", "none", "--pull=false", *labels_args(lab), "--tag", tag, str(tmp)],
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

    def _gateway_port(self, gw: str) -> int:
        for _ in range(40):
            r = self.docker.run(["port", gw, "8080/tcp"], check=False, timeout=30)
            for line in r.stdout.splitlines():
                host, _, port = line.strip().rpartition(":")
                if host == "127.0.0.1" and port.isdigit():
                    return int(port)
                if host and host != "127.0.0.1":
                    raise RuntimeBlocked(f"gateway published on a non-loopback address ({host})")
            time.sleep(0.25)
        st = (self.docker.inspect(gw) or {}).get("State") or {}
        raise RuntimeBlocked(
            f"gateway is not published on 127.0.0.1 (state {st.get('Status')}, exit "
            f"{st.get('ExitCode')}): {self.docker.logs(gw, max_bytes=600)!r}"
        )

    def client(self, port: int, spec: RuntimeSpec, *, resolver: Any = None) -> SafeHttpClient:
        pol = DestinationPolicy(
            destinations=(
                Destination(
                    target_name="replica",
                    scheme="http",
                    host="127.0.0.1",
                    port=port,
                    methods=frozenset({"GET", "HEAD", "OPTIONS", "POST"}),
                    allowed_addresses=("127.0.0.1/32",),
                ),
            )
        )
        return SafeHttpClient(
            pol, rate=spec.max_requests_per_second, timeout=spec.request_timeout_seconds, resolver=resolver
        )

    def _wait_healthy(self, port: int, spec: RuntimeSpec, timeout: float = 30.0) -> None:
        end = time.monotonic() + timeout
        last = ""
        with self.client(port, spec) as c:
            c.limiter.rate = 20.0
            while time.monotonic() < end:
                try:
                    status = c.request("GET", f"http://127.0.0.1:{port}{spec.health_path}").status
                    if status == 200:
                        return
                    last = f"HTTP {status}"
                except Exception as exc:  # noqa: BLE001 - retried until the deadline
                    last = exc.__class__.__name__
                time.sleep(0.25)
        raise RuntimeBlocked(f"target did not become healthy within {timeout:g}s ({last})")

    # ------------------------------------------------------------------ identity (TGT-09, AC-M5-18)
    def observe_identity(self, env_id: str, *, gw_port: int, container: str, spec: RuntimeSpec) -> Identity:
        data = self.docker.owned(container, "container", env_id)
        if data is None:
            raise IntegrityViolation("target container missing or not owned by this environment")
        st = data.get("State") or {}
        with self.client(gw_port, spec) as c:
            body = c.request("GET", f"http://127.0.0.1:{gw_port}{spec.health_path}").body
        return Identity(
            str(data.get("Id")),
            str(st.get("StartedAt")),
            str(data.get("Image")),
            gw_port,
            hashlib.sha256(body).hexdigest(),
        )

    def verify_identity(self, env_id: str, spec: RuntimeSpec, *, action_id: str | None = None) -> dict[str, Any]:
        """Re-verify the runtime identity immediately before an action. Refusal is recorded."""
        row = self.row(env_id)
        if row["state"] != "in_use" or not row["baseline_json"]:
            return self._identity_result(env_id, action_id, None, None, "unavailable", f"environment is {row['state']}")
        base = json.loads(row["baseline_json"])
        expected = Identity(**base["identity"])
        prefix = f"safe-{env_id[4:16].lower()}"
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
                observed = self.observe_identity(env_id, gw_port=expected.gateway_port, container=name, spec=spec)
                if observed.version_sha256 != expected.version_sha256:
                    problems.append("version endpoint changed")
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
            "container, image, start time and version unchanged",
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
        prefix = f"safe-{env_id[4:16].lower()}"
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
            _render_env(spec.env, creds["identities"], creds["canary"], creds["build"]),
            lim,
        )
        self._start(env_id, ts)
        port = base["identity"]["gateway_port"]
        self._wait_healthy(port, spec)
        ident = self.observe_identity(env_id, gw_port=port, container=ts.name, spec=spec)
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
        name = f"safe-{env_id[4:16].lower()}-{spec.target_service.name}"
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


def _render_env(env: dict[str, str], creds: dict[str, str], canary: str, build: str) -> dict[str, str]:
    import re

    out: dict[str, str] = {}
    for k, v in env.items():

        def sub(m: re.Match[str]) -> str:
            ph = m.group(1)
            if ph == "canary":
                return canary
            if ph == "build":
                return build
            name = ph.split(":", 1)[1]
            if name not in creds:
                raise AuthorizationDenied(f"placeholder names an unknown identity {name!r}")
            return creds[name]

        out[k] = re.sub(r"\{([^}]*)\}", sub, v)
    return out
