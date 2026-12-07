#!/usr/bin/env python3
"""M11 C6: measure NFR-01…03 (AC-M11-21) in a temporary SAFE home. Synthetic only; loopback only.

* NFR-01: service idle CPU < 1 % and RSS < 300 MiB (30 s of samples, no assessment active);
* NFR-02: engine event -> SSE client latency p95 < 1 s on loopback (100 events appended by a separate writer);
* NFR-03: after ``kill -9`` of the service, a restarted service reconciles assessments to a correct state within
  10 s (time from restart until /health answers and no assessment is left in a running state without a live owner).

    uv run python tools/m11_nfr.py [--out FILE]
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from safe_framework.supervision import procinfo  # noqa: E402


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def safe(env: dict[str, str], *args: str, timeout: float = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "safe_framework.cli.main", *args],
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def start_service(env: dict[str, str], port: int) -> subprocess.Popen[bytes]:
    proc = subprocess.Popen(
        [sys.executable, "-m", "safe_framework.cli.main", "serve", "--port", str(port)],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/v1/health", timeout=1) as r:
                if r.status == 200:
                    return proc
        except OSError:
            time.sleep(0.1)
    proc.kill()
    raise SystemExit("service did not become healthy")


def cpu_seconds(pid: int) -> float:
    out = subprocess.run(["/bin/ps", "-o", "time=", "-p", str(pid)], capture_output=True, text=True, check=False)
    t = out.stdout.strip()
    if not t:
        return 0.0
    parts = [float(x) for x in t.replace("-", ":").split(":")]
    secs = 0.0
    for p in parts:
        secs = secs * 60 + p
    return secs


def nfr01(pid: int, seconds: float = 30.0) -> dict[str, Any]:
    time.sleep(5)  # let start-up settle
    c0, t0 = cpu_seconds(pid), time.monotonic()
    rss = []
    while time.monotonic() - t0 < seconds:
        rss.append(procinfo.tree_rss_bytes(pid))
        time.sleep(1)
    cpu = (cpu_seconds(pid) - c0) / (time.monotonic() - t0) * 100
    peak = max(rss)
    return {
        "idle_cpu_percent": round(cpu, 3),
        "rss_peak_mib": round(peak / 2**20, 1),
        "met": cpu < 1.0 and peak < 300 * 2**20,
        "note": "ps cumulative CPU time over the window (10 ms resolution); RSS of the service process tree",
    }


def nfr02(env: dict[str, str], port: int, state: Path, n: int = 100) -> dict[str, Any]:
    token = (state / "run" / "cli-token").read_text().strip()
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/v1/events/stream", headers={"Authorization": f"Bearer {token}"}
    )
    received: dict[str, float] = {}
    stop = threading.Event()

    def reader() -> None:
        with urllib.request.urlopen(req, timeout=60) as r:
            for raw in r:
                line = raw.decode(errors="replace")
                if line.startswith("data:") and "nfr-probe-" in line:
                    k = line.split("nfr-probe-", 1)[1].split('"', 1)[0]
                    received[k] = time.monotonic()
                if stop.is_set() or len(received) >= n:
                    return

    th = threading.Thread(target=reader, daemon=True)
    th.start()
    time.sleep(1.0)
    import sqlite3

    sent: dict[str, float] = {}
    conn = sqlite3.connect(state / "state.db", timeout=10)
    for i in range(n):
        key = f"{i:04d}"
        sent[key] = time.monotonic()
        conn.execute(
            "INSERT INTO events(assessment_id, type, level, created_at, mono_ns, payload_json) VALUES (NULL,'log',"
            "'info',strftime('%Y-%m-%dT%H:%M:%fZ','now'),?,?)",
            (time.monotonic_ns(), json.dumps({"message": f"nfr-probe-{key}"})),
        )
        conn.commit()
        time.sleep(0.05)
    conn.close()
    th.join(timeout=15)
    stop.set()
    lat = sorted(received[k] - sent[k] for k in sent if k in received)
    p95 = lat[int(0.95 * (len(lat) - 1))] if lat else None
    return {
        "events": n,
        "delivered": len(lat),
        "p50_s": round(statistics.median(lat), 4) if lat else None,
        "p95_s": None if p95 is None else round(p95, 4),
        "met": p95 is not None and p95 < 1.0 and len(lat) == n,
        "note": "events written by a separate process into the database the service watches; delivery measured at "
        "an SSE client on loopback",
    }


def nfr03(env: dict[str, str], port: int, proc: subprocess.Popen[bytes], state: Path) -> dict[str, Any]:
    st = safe(env, "assess", "nfr-target", "--simulate", "--depth", "deep", "--json")
    aid = json.loads(st.stdout)["assessment_id"] if st.returncode == 0 else None
    time.sleep(2)
    os.killpg(proc.pid, signal.SIGKILL)
    proc.wait()
    t0 = time.monotonic()
    proc2 = start_service(env, port)
    healthy = time.monotonic() - t0
    deadline = t0 + 30
    settled = None
    while time.monotonic() < deadline:
        out = safe(env, "status", aid, "--json") if aid else None
        if out is not None and out.returncode == 0:
            s = json.loads(out.stdout)
            if s["state"] in ("INTERRUPTED", "COMPLETED", "COMPLETED_WITH_LIMITATIONS", "RUNNING", "FAILED"):
                alive = s["state"] != "RUNNING" or s.get("activity", {}).get("indicator") not in ("stalled", "orphaned")
                if alive:
                    settled = time.monotonic() - t0
                    break
        time.sleep(0.2)
    proc2.send_signal(signal.SIGTERM)
    proc2.wait(timeout=30)
    return {
        "assessment": aid,
        "health_after_restart_s": round(healthy, 3),
        "reconciled_after_s": None if settled is None else round(settled, 3),
        "met": settled is not None and settled <= 10.0,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path)
    a = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix="safe-m11-nfr-") as tmp:
        root = Path(tmp)
        repo = root / "nfr-target"
        repo.mkdir()
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        (repo / "app.py").write_text("print('synthetic')\n")
        subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
        subprocess.run(
            ["git", "-C", str(repo), "-c", "user.name=SAFE", "-c", "user.email=safe@example.com", "commit", "-qm", "x"],
            check=True,
        )
        env = {
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            "HOME": str(root),
            "SAFE_STATE_DIR": str(root / "state"),
            "SAFE_EVIDENCE_DIR": str(root / "evidence"),
            "PYTHONPATH": str(ROOT / "src"),
        }
        assert safe(env, "init").returncode == 0
        assert safe(env, "target", "add", str(repo), "--name", "nfr-target", "--attest").returncode == 0
        port = free_port()
        proc = start_service(env, port)
        report = {"nfr01": nfr01(proc.pid), "nfr02": nfr02(env, port, root / "state")}
        report["nfr03"] = nfr03(env, port, proc, root / "state")
    report["all_met"] = all(report[k]["met"] for k in ("nfr01", "nfr02", "nfr03"))
    for k in ("nfr01", "nfr02", "nfr03"):
        print(f"::safe-result:: {k}={json.dumps(report[k], sort_keys=True)}")
    if a.out:
        a.out.write_text(json.dumps(report, indent=1))
    return 0 if report["all_met"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
