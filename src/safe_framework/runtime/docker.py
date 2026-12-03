"""Minimal, typed wrapper around the Docker CLI (argument lists only; never a shell).

SAFE shares the owner's Docker installation with other projects. It therefore touches only objects
that carry its own labels (``safe.owner=safe`` plus the environment id) and that it recorded in the
inventory before creating them. Ownership is re-checked by inspecting labels immediately before any
removal. SAFE never changes Docker's global settings, contexts or other projects' objects, and
never pulls images implicitly (``--pull never`` / ``--pull=false``).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from safe_framework.errors import PrerequisiteMissing, SafeError
from safe_framework.redaction import redact_text

OWNER_LABEL = "safe.owner"
OWNER_VALUE = "safe"
ENV_LABEL = "safe.environment"
CANDIDATES = (
    "/usr/local/bin/docker",
    "/opt/homebrew/bin/docker",
    str(Path.home() / ".docker" / "bin" / "docker"),
    "/Applications/Docker.app/Contents/Resources/bin/docker",
)
ENV_KEEP = ("HOME", "USER", "LOGNAME", "LANG", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG")


class DockerError(SafeError):
    code = "docker_error"


@dataclass(frozen=True)
class DockerResult:
    returncode: int
    stdout: str
    stderr: str


def find_docker() -> str | None:
    found = shutil.which("docker")
    for c in ((found,) if found else ()) + CANDIDATES:
        if c and os.path.isabs(c) and os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return None


def optional_docker(executable: str | None = None) -> Docker | None:
    """The Docker CLI when present, else None. Staging and production sessions need no container runtime;
    isolated replicas still fail closed when Docker is missing (EnvironmentManager requires it)."""
    try:
        return Docker(executable)
    except PrerequisiteMissing:
        return None


class Docker:
    """Short-lived CLI invocations with timeouts; containers themselves live in Docker's VM."""

    def __init__(self, executable: str | None = None, *, timeout: float = 120.0):
        exe = executable or find_docker()
        if exe is None:
            raise PrerequisiteMissing(
                "Docker CLI not found; container-based runtime isolation is unavailable", code="runtime_unavailable"
            )
        self.exe = exe
        self.timeout = timeout

    def _env(self) -> dict[str, str]:
        env = {k: os.environ[k] for k in ENV_KEEP if k in os.environ}
        env["PATH"] = os.pathsep.join(sorted({os.path.dirname(self.exe), "/usr/bin", "/bin", "/usr/local/bin"}))
        return env

    def run(
        self, args: list[str], *, timeout: float | None = None, check: bool = True, input_bytes: bytes | None = None
    ) -> DockerResult:
        try:
            p = subprocess.run(
                [self.exe, *args],
                input=input_bytes,
                capture_output=True,
                timeout=timeout or self.timeout,
                env=self._env(),
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise DockerError(f"docker {args[0]} timed out") from exc
        out = DockerResult(p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace"))
        if check and p.returncode != 0:
            raise DockerError(f"docker {' '.join(args[:2])} failed: {redact_text(out.stderr.strip())[:400]}")
        return out

    # ------------------------------------------------------------------ queries
    def info(self) -> dict[str, Any]:
        r = self.run(["info", "--format", "{{json .}}"], timeout=30)
        data: dict[str, Any] = json.loads(r.stdout)
        return data

    def version(self) -> dict[str, Any]:
        r = self.run(["version", "--format", "{{json .}}"], timeout=30)
        data: dict[str, Any] = json.loads(r.stdout)
        return data

    def inspect(self, ref: str, *, kind: str = "container") -> dict[str, Any] | None:
        sub = {
            "container": ["container", "inspect"],
            "network": ["network", "inspect"],
            "image": ["image", "inspect"],
            "volume": ["volume", "inspect"],
        }[kind]
        r = self.run([*sub, ref], check=False, timeout=30)
        if r.returncode != 0:
            return None
        data = json.loads(r.stdout)
        return data[0] if isinstance(data, list) and data else None

    def ids_with_label(self, kind: str, label: str) -> list[str]:
        cmd = {
            "container": ["ps", "-aq"],
            "network": ["network", "ls", "-q"],
            "image": ["images", "-q"],
            "volume": ["volume", "ls", "-q"],
        }[kind]
        r = self.run([*cmd, "--filter", f"label={label}"], timeout=30)
        return sorted({x for x in r.stdout.split() if x})

    def owned(self, ref: str, kind: str, environment_id: str) -> dict[str, Any] | None:
        """The object's inspect data if (and only if) SAFE created it for this environment."""
        data = self.inspect(ref, kind=kind)
        if data is None:
            return None
        labels = (data.get("Config") or {}).get("Labels") if kind in ("container", "image") else data.get("Labels")
        labels = labels or {}
        if labels.get(OWNER_LABEL) == OWNER_VALUE and labels.get(ENV_LABEL) == environment_id:
            return data
        return None

    def logs(self, container: str, *, max_bytes: int = 65536) -> str:
        r = self.run(["logs", "--tail", "200", container], check=False, timeout=30)
        return (r.stdout + r.stderr)[-max_bytes:]

    def stats(self, container: str) -> dict[str, Any] | None:
        r = self.run(["stats", "--no-stream", "--format", "{{json .}}", container], check=False, timeout=30)
        if r.returncode != 0 or not r.stdout.strip():
            return None
        data: dict[str, Any] = json.loads(r.stdout.strip().splitlines()[-1])
        return data


def labels_args(labels: dict[str, str]) -> list[str]:
    out: list[str] = []
    for k, v in sorted(labels.items()):
        out += ["--label", f"{k}={v}"]
    return out
