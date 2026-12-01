"""Running the local service: loopback bind, single instance, CLI token, service record.

``safe serve`` binds only to the validated loopback address (HOST-01/02), refuses to start when
another SAFE service holds the instance lock or the port is in use (it never kills the owner of
the port), mints a fresh CLI bearer token (0600 file) and records ``run/service.json`` with its
process identity so ``safe shutdown`` can find it without signalling by name.
"""

from __future__ import annotations

import errno
import fcntl
import json
import os
import signal
import socket
import time
from pathlib import Path
from typing import Any

import uvicorn

from safe_framework.engine.controller import Engine
from safe_framework.errors import Conflict, ValidationFailed
from safe_framework.fsutil import atomic_write_private, check_private_file
from safe_framework.paths import Layout
from safe_framework.service.app import create_app
from safe_framework.service.security import GatewaySettings, mint, sha256_hex
from safe_framework.supervision import identity
from safe_framework.timeutil import now_iso
from safe_framework.version import __version__


def check_port_available(host: str, port: int) -> None:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as s:
        try:
            s.bind((host, port))
        except OSError as exc:
            if exc.errno == errno.EADDRINUSE:
                raise Conflict(
                    f"port {port} on {host} is already in use; choose another with --port "
                    "(SAFE never stops the process that owns it)",
                    code="port_in_use",
                ) from exc
            raise


def service_url(host: str, port: int) -> str:
    h = f"[{host}]" if ":" in host else host
    return f"http://{h}:{port}"


def read_service_info(layout: Layout) -> dict[str, Any] | None:
    path = layout.service_file
    if not path.exists():
        return None
    try:
        check_private_file(path)
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def service_identity(info: dict[str, Any]) -> identity.ProcessIdentity | None:
    try:
        return identity.ProcessIdentity(
            pid=int(info["pid"]),
            pgid=int(info["pgid"]),
            sid=info.get("sid"),
            start_time=str(info["start_time"]),
            exe=None,
            boot_id=str(info["boot_id"]),
            uid=int(info["uid"]),
        )
    except (KeyError, TypeError, ValueError):
        return None


def service_running(layout: Layout) -> dict[str, Any] | None:
    """The recorded service, only if its process identity still validates (PID + start time)."""
    info = read_service_info(layout)
    if info is None:
        return None
    ident = service_identity(info)
    if ident is None or not identity.process_alive(ident):
        return None
    return info


def read_cli_token(layout: Layout) -> str | None:
    path = layout.cli_token_file
    if not path.exists():
        return None
    check_private_file(path)
    return path.read_text().strip() or None


class InstanceLock:
    def __init__(self, path: Path):
        self.path = path
        self.fd: int | None = None

    def acquire(self) -> None:
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            os.close(fd)
            raise Conflict(
                "another SAFE service is already running for this state directory", code="service_running"
            ) from exc
        self.fd = fd

    def release(self) -> None:
        if self.fd is not None:
            fcntl.flock(self.fd, fcntl.LOCK_UN)
            os.close(self.fd)
            self.fd = None


def serve(engine: Engine, *, port: int | None = None) -> int:
    cfg = engine.config.service
    host = cfg.host  # validated loopback literal (config schema)
    port = port or cfg.port
    if not (1024 <= port <= 65535):
        raise ValidationFailed("port must be between 1024 and 65535")
    layout = engine.layout
    lock = InstanceLock(layout.service_lock)
    lock.acquire()
    try:
        check_port_available(host, port)
        token = mint("safec")
        atomic_write_private(layout.cli_token_file, token.encode())
        settings = GatewaySettings(
            port=port,
            max_request_bytes=cfg.max_request_bytes,
            mutations_per_minute=cfg.mutations_per_minute,
            session_idle_hours=cfg.session_idle_hours,
            cli_token_sha256=sha256_hex(token),
        )
        holder: dict[str, uvicorn.Server] = {}

        def request_shutdown() -> None:
            holder["server"].should_exit = True

        app = create_app(engine, settings, on_shutdown_request=request_shutdown)
        config = uvicorn.Config(
            app,
            host=host,
            port=port,
            log_level="warning",
            access_log=False,
            server_header=False,
            date_header=True,
            proxy_headers=False,
            forwarded_allow_ips="",
            ws="none",
            lifespan="on",
            timeout_graceful_shutdown=3,
            limit_concurrency=64,
            h11_max_incomplete_event_size=16 * 1024,
        )
        server = uvicorn.Server(config)
        holder["server"] = server
        me = identity.capture(os.getpid())
        info = {
            "pid": os.getpid(),
            "pgid": os.getpgrp(),
            "sid": me.sid if me else None,
            "start_time": me.start_time if me else None,
            "boot_id": me.boot_id if me else None,
            "uid": os.getuid(),
            "host": host,
            "port": port,
            "url": service_url(host, port),
            "started_at": now_iso(),
            "version": __version__,
        }
        atomic_write_private(layout.service_file, json.dumps(info).encode())
        print(
            f"SAFE service listening on {service_url(host, port)}/ (loopback only). Open the console with `safe open`.",
            flush=True,
        )
        server.run()
        return 0
    finally:
        for path in (layout.service_file, layout.cli_token_file):
            try:
                if path == layout.service_file:
                    current = read_service_info(layout)
                    if current is None or current.get("pid") != os.getpid():
                        continue
                path.unlink()
            except FileNotFoundError:
                pass
        lock.release()


def wait_for_health(url: str, timeout: float = 15.0) -> bool:
    import httpx

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            r = httpx.get(f"{url}/api/v1/health", timeout=1.0)
            if r.status_code == 200:
                return True
        except httpx.HTTPError:
            pass
        time.sleep(0.2)
    return False


def terminate_service(layout: Layout) -> bool:
    """Fallback when the API is unreachable: SIGTERM the *recorded and validated* service process."""
    info = read_service_info(layout)
    ident = service_identity(info) if info else None
    if ident is None:
        return False
    res = identity.signal_process(ident, signal.SIGTERM)
    return res.sent
