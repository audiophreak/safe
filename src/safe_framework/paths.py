"""Runtime layout: private state directory and private evidence directory (DATA-01).

Precedence for each directory: explicit argument > environment variable > configuration file
(evidence directory only) > platform default.

* macOS state: ``~/Library/Application Support/SAFE``
* Linux state: ``$XDG_STATE_HOME/safe`` (default ``~/.local/state/safe``)
* Evidence (all platforms): ``~/SecurityAssessments``
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path

ENV_STATE_DIR = "SAFE_STATE_DIR"
ENV_EVIDENCE_DIR = "SAFE_EVIDENCE_DIR"


_IS_DARWIN: bool = sys.platform == "darwin"


def default_state_dir() -> Path:
    if _IS_DARWIN:
        return Path.home() / "Library" / "Application Support" / "SAFE"
    xdg = os.environ.get("XDG_STATE_HOME")
    base = Path(xdg) if xdg and os.path.isabs(xdg) else Path.home() / ".local" / "state"
    return base / "safe"


def default_evidence_dir() -> Path:
    return Path.home() / "SecurityAssessments"


@dataclass(frozen=True)
class Layout:
    state_dir: Path
    evidence_dir: Path

    @property
    def config_file(self) -> Path:
        return self.state_dir / "config.yaml"

    @property
    def db_file(self) -> Path:
        return self.state_dir / "state.db"

    @property
    def run_dir(self) -> Path:
        return self.state_dir / "run"

    @property
    def logs_dir(self) -> Path:
        return self.state_dir / "logs"

    @property
    def backups_dir(self) -> Path:
        return self.state_dir / "backups"

    @property
    def service_file(self) -> Path:
        return self.run_dir / "service.json"

    @property
    def service_lock(self) -> Path:
        return self.run_dir / "service.lock"

    @property
    def cli_token_file(self) -> Path:
        return self.run_dir / "cli-token"

    def assessment_dir(self, assessment_id: str) -> Path:
        return self.evidence_dir / assessment_id


def _abs(p: str | os.PathLike[str]) -> Path:
    path = Path(p).expanduser()
    if not path.is_absolute():
        path = Path.cwd() / path
    return Path(os.path.normpath(path))


def resolve_state_dir(explicit: str | os.PathLike[str] | None = None) -> Path:
    if explicit:
        return _abs(explicit)
    env = os.environ.get(ENV_STATE_DIR)
    if env:
        return _abs(env)
    return default_state_dir()


def resolve_evidence_dir(explicit: str | os.PathLike[str] | None = None, configured: str | None = None) -> Path:
    if explicit:
        return _abs(explicit)
    env = os.environ.get(ENV_EVIDENCE_DIR)
    if env:
        return _abs(env)
    if configured:
        return _abs(configured)
    return default_evidence_dir()
