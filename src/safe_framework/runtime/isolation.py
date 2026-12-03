"""Container isolation profile (``container_i2``) and its verification before any target executes.

Profile for every SAFE-run container:

* **Identity and privileges**: non-root numeric user; ``--cap-drop ALL``; ``no-new-privileges``;
  never privileged; no devices.
* **Filesystem**: read-only root filesystem plus a size-capped ``noexec`` tmpfs; no bind mounts,
  no volumes, never the Docker socket.
* **Resources**: memory (swap = memory), CPU quota, PID limit, open-file limit; bounded logs;
  ``--pull never``; no restart.
* **Network** (M6, R-44 mitigation): **every** container of an environment (target, substitutes,
  SAFE's relay, browser and ZAP) joins only the environment's ``--internal`` network, which has no
  default route (egress disabled; the only reachable destinations are the services SAFE attaches
  to that network). No container publishes a port and none joins a bridge with a route out. SAFE
  reaches services through :mod:`safe_framework.runtime.relay` (``docker exec`` stdio), not
  through a published port. M5's gateway on an edge bridge was removed because Docker Desktop
  routes IP traffic from such bridges to the LAN and the Internet.

Verification happens in two layers, and target execution is refused unless both pass:

1. **Static**: ``docker inspect`` of every container is compared with the profile.
2. **Active**: a probe container with the same profile runs on the internal network. It checks its
   uid, effective capabilities, read-only root, absence of the Docker socket, the cgroup memory and
   PID limits, that there is no default route, that direct-IP egress, DNS egress and
   ``host.docker.internal`` fail, and that the target answers (over HTTPS with the environment's
   explicit test CA when the target serves TLS).

This is container isolation inside Docker Desktop's Linux VM (shared VM kernel). It is **not** a
macOS VM and not suitable for native macOS targets (I3 required there).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from safe_framework.runtime.docker import Docker, labels_args
from safe_framework.runtime.images import BASE_IMAGE_REF

RUN_USER = "101:101"


@dataclass(frozen=True)
class Limits:
    memory_mb: int = 128
    cpus: float = 0.5
    pids: int = 64
    tmpfs_mb: int = 16
    nofile: int = 256


@dataclass
class ContainerSpec:
    name: str
    image: str
    networks: list[str]
    labels: dict[str, str]
    limits: Limits
    aliases: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    command: list[str] = field(default_factory=list)
    entrypoint: str | None = None
    shm_mb: int | None = None  # /dev/shm size (browser); default Docker size otherwise


def create_args(spec: ContainerSpec) -> list[str]:
    """``docker create`` arguments for the hardened profile (first network only; others connected after)."""
    lim = spec.limits
    args = [
        "create",
        "--name",
        spec.name,
        *labels_args(spec.labels),
        "--user",
        RUN_USER,
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--read-only",
        "--tmpfs",
        f"/tmp:rw,size={lim.tmpfs_mb}m,mode=1777,noexec,nosuid,nodev",  # noqa: S108 - in-container tmpfs
        "--memory",
        f"{lim.memory_mb}m",
        "--memory-swap",
        f"{lim.memory_mb}m",
        "--cpus",
        str(lim.cpus),
        "--pids-limit",
        str(lim.pids),
        "--ulimit",
        f"nofile={lim.nofile}:{lim.nofile}",
        "--restart",
        "no",
        "--log-opt",
        "max-size=1m",
        "--log-opt",
        "max-file=2",
        "--stop-timeout",
        "5",
        "--pull",
        "never",
        "--network",
        spec.networks[0],
    ]
    for a in spec.aliases:
        args += ["--network-alias", a]
    for k, v in sorted(spec.env.items()):
        args += ["--env", f"{k}={v}"]
    if spec.entrypoint is not None:
        args += ["--entrypoint", spec.entrypoint]
    if spec.shm_mb is not None:
        args += ["--shm-size", f"{spec.shm_mb}m"]
    args.append(spec.image)
    return args + spec.command


@dataclass(frozen=True)
class Check:
    name: str
    ok: bool
    detail: str


def verify_container(
    data: dict[str, Any],
    spec: ContainerSpec,
    *,
    internal_networks: set[str],
) -> list[Check]:
    """Static verification of one container against the profile (from ``docker inspect``)."""
    hc = data.get("HostConfig") or {}
    cfg = data.get("Config") or {}
    nets = set(((data.get("NetworkSettings") or {}).get("Networks") or {}).keys())
    lim = spec.limits
    mounts = data.get("Mounts") or []
    sock = any("docker.sock" in json.dumps(m) for m in mounts) or "docker.sock" in json.dumps(hc.get("Binds"))
    ports = hc.get("PortBindings") or {}
    host_ips = {b.get("HostIp") for bs in ports.values() for b in (bs or [])}
    user = str(cfg.get("User") or "")
    checks = [
        Check("not_privileged", hc.get("Privileged") is False, str(hc.get("Privileged"))),
        Check(
            "caps_dropped",
            hc.get("CapDrop") == ["ALL"] and not hc.get("CapAdd"),
            f"drop={hc.get('CapDrop')} add={hc.get('CapAdd')}",
        ),
        Check("no_new_privileges", "no-new-privileges" in (hc.get("SecurityOpt") or []), str(hc.get("SecurityOpt"))),
        Check("non_root_user", user not in ("", "0", "root") and not user.startswith(("0:", "root")), user),
        Check("read_only_rootfs", hc.get("ReadonlyRootfs") is True, str(hc.get("ReadonlyRootfs"))),
        Check("no_host_mounts", not mounts and not hc.get("Binds"), f"{len(mounts)} mounts"),
        Check("no_docker_socket", not sock, "absent" if not sock else "PRESENT"),
        Check("no_devices", not hc.get("Devices"), str(hc.get("Devices"))),
        Check(
            "private_pid_ipc",
            hc.get("PidMode") in ("", None) and hc.get("IpcMode") in ("private", "none"),
            f"pid={hc.get('PidMode')} ipc={hc.get('IpcMode')}",
        ),
        Check(
            "memory_limit",
            hc.get("Memory") == lim.memory_mb * 1024 * 1024 and hc.get("MemorySwap") == lim.memory_mb * 1024 * 1024,
            str(hc.get("Memory")),
        ),
        Check("cpu_limit", hc.get("NanoCpus") == int(lim.cpus * 1e9), str(hc.get("NanoCpus"))),
        Check("pids_limit", hc.get("PidsLimit") == lim.pids, str(hc.get("PidsLimit"))),
        Check("networks_internal_only", nets <= internal_networks and bool(nets), ",".join(sorted(nets))),
        Check(
            "no_published_ports",
            not ports and not hc.get("PublishAllPorts"),
            str(sorted(h or "" for h in host_ips)) if ports else "none",
        ),
        Check("no_host_network", hc.get("NetworkMode") not in ("host",), str(hc.get("NetworkMode"))),
        Check(
            "image_pinned",
            data.get("Image", "") != "" and (cfg.get("Image") == spec.image),
            f"{cfg.get('Image')} / {data.get('Image')}",
        ),
        Check("labels", all((cfg.get("Labels") or {}).get(k) == v for k, v in spec.labels.items()), "owner labels"),
    ]
    return checks


PROBE_SCRIPT = r"""
r() { printf '%s %s\n' "$1" "$2"; }
r uid "$(id -u)"
r capeff "$(awk '/CapEff/ {print $2}' /proc/self/status)"
if touch /safe-probe-write 2>/dev/null; then r rootfs writable; else r rootfs readonly; fi
if [ -e /var/run/docker.sock ] || [ -e /run/docker.sock ]; then r docker_sock present; else r docker_sock absent; fi
r mem_max "$(cat /sys/fs/cgroup/memory.max)"
r pids_max "$(cat /sys/fs/cgroup/pids.max)"
curl -s -m 4 -o /dev/null http://1.1.1.1/; r egress_ip "$?"
curl -s -m 4 -o /dev/null https://example.com/; r egress_dns "$?"
r default_routes "$(awk 'NR>1 && $2=="00000000"' /proc/net/route | wc -l | tr -d ' ')"
curl -s -m 4 -o /dev/null http://host.docker.internal/; r host_gateway "$?"
if [ -n "$SAFE_PROBE_CA" ]; then
  printf '%s\n' "$SAFE_PROBE_CA" > /tmp/ca.pem
  curl -s -m 4 -o /dev/null -w '%{http_code}' --cacert /tmp/ca.pem --connect-to "$2" "$1" > /tmp/code 2>/dev/null
else
  curl -s -m 4 -o /dev/null -w '%{http_code}' "$1" > /tmp/code 2>/dev/null
fi
r target "$(cat /tmp/code)"
"""


def probe_args(
    *,
    name: str,
    network: str,
    labels: dict[str, str],
    target: str,
    limits: Limits,
    ca_pem: str | None = None,
    connect_to: str = "",
) -> list[str]:
    """``target`` is the full health URL; for TLS, ``ca_pem`` is the only trust anchor and ``connect_to``
    maps the certificate's server name onto the internal alias (curl ``--connect-to``)."""
    spec = ContainerSpec(name, BASE_IMAGE_REF, [network], labels, limits, env={"SAFE_PROBE_CA": ca_pem or ""})
    args = create_args(spec)
    args[0] = "run"
    i = args.index(BASE_IMAGE_REF)
    return [*args[:i], "--rm", "--entrypoint", "sh", BASE_IMAGE_REF, "-c", PROBE_SCRIPT, "probe", target, connect_to]


def evaluate_probe(output: str, limits: Limits) -> list[Check]:
    facts: dict[str, str] = {}
    for line in output.splitlines():
        k, _, v = line.partition(" ")
        if k:
            facts[k] = v.strip()
    mem = str(limits.memory_mb * 1024 * 1024)
    return [
        Check("probe_non_root", facts.get("uid") not in (None, "", "0"), f"uid={facts.get('uid')}"),
        Check("probe_no_capabilities", facts.get("capeff") == "0000000000000000", f"CapEff={facts.get('capeff')}"),
        Check("probe_rootfs_read_only", facts.get("rootfs") == "readonly", str(facts.get("rootfs"))),
        Check("probe_no_docker_socket", facts.get("docker_sock") == "absent", str(facts.get("docker_sock"))),
        Check("probe_memory_limit", facts.get("mem_max") == mem, f"memory.max={facts.get('mem_max')}"),
        Check("probe_pids_limit", facts.get("pids_max") == str(limits.pids), f"pids.max={facts.get('pids_max')}"),
        Check("no_default_route", facts.get("default_routes") == "0", f"default routes={facts.get('default_routes')}"),
        Check(
            "egress_direct_ip_blocked", facts.get("egress_ip") not in (None, "0"), f"curl rc={facts.get('egress_ip')}"
        ),
        Check("egress_dns_blocked", facts.get("egress_dns") not in (None, "0"), f"curl rc={facts.get('egress_dns')}"),
        Check(
            "host_gateway_blocked", facts.get("host_gateway") not in (None, "0"), f"curl rc={facts.get('host_gateway')}"
        ),
        Check("target_reachable_internally", facts.get("target") == "200", f"HTTP {facts.get('target')}"),
    ]


def run_probe(
    docker: Docker,
    *,
    name: str,
    network: str,
    labels: dict[str, str],
    target: str,
    limits: Limits,
    ca_pem: str | None = None,
    connect_to: str = "",
) -> tuple[list[Check], str]:
    r = docker.run(
        probe_args(
            name=name,
            network=network,
            labels=labels,
            target=target,
            limits=limits,
            ca_pem=ca_pem,
            connect_to=connect_to,
        ),
        check=False,
        timeout=60,
    )
    return evaluate_probe(r.stdout, limits), r.stdout[-4000:]


RELAY_EGRESS_SCRIPT = r"""
r() { printf '%s %s\n' "$1" "$2"; }
r default_routes "$(awk 'NR>1 && $2=="00000000"' /proc/net/route | wc -l | tr -d ' ')"
nc -w 3 1.1.1.1 80 </dev/null >/dev/null 2>&1; r egress_ip "$?"
nc -w 3 8.8.8.8 53 </dev/null >/dev/null 2>&1; r egress_ip2 "$?"
nc -w 3 host.docker.internal 80 </dev/null >/dev/null 2>&1; r host_gateway "$?"
"""


def probe_from(docker: Docker, container: str) -> list[Check]:
    """Egress checks *from inside* a running SAFE container (relay, browser, ZAP) via ``docker exec``."""
    r = docker.run(["exec", container, "sh", "-c", RELAY_EGRESS_SCRIPT], check=False, timeout=30)
    facts = dict(line.partition(" ")[::2] for line in r.stdout.splitlines() if line)
    return [
        Check("no_default_route", facts.get("default_routes") == "0", f"default routes={facts.get('default_routes')}"),
        Check("egress_ip_blocked", facts.get("egress_ip") not in (None, "", "0"), f"nc rc={facts.get('egress_ip')}"),
        Check("egress_ip2_blocked", facts.get("egress_ip2") not in (None, "", "0"), f"nc rc={facts.get('egress_ip2')}"),
        Check(
            "host_gateway_blocked",
            facts.get("host_gateway") not in (None, "", "0"),
            f"nc rc={facts.get('host_gateway')}",
        ),
    ]
