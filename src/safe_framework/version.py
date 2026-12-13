"""Version information (single source of truth for the package version)."""

from __future__ import annotations

import platform
import sqlite3
import sys
from importlib import metadata

DISTRIBUTION = "safe-assessment-framework"
MILESTONE = "R8"  # standalone readiness program (issue #5), readiness candidate
SCHEMA_VERSION = 1  # interchange schema version (ADR-0008)

try:
    __version__ = metadata.version(DISTRIBUTION)
except metadata.PackageNotFoundError:  # pragma: no cover - source tree without installation
    __version__ = "0.0.0+unknown"


def version_info() -> dict[str, str | int]:
    """Return version facts without secrets or personal data."""
    return {
        "product": "SAFE",
        "distribution": DISTRIBUTION,
        "version": __version__,
        "milestone": MILESTONE,
        "interchange_schema_version": SCHEMA_VERSION,
        "python": platform.python_version(),
        "implementation": sys.implementation.name,
        "sqlite": sqlite3.sqlite_version,
        "platform": sys.platform,
        "machine": platform.machine(),
    }
