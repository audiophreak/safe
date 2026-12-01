"""Resource safeguards: disk preflight, free-space reserve, per-assessment storage quota (RES-01,
NFR-05)."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from pathlib import Path

from safe_framework.config import StorageConfig
from safe_framework.errors import InsufficientStorage
from safe_framework.fsutil import free_bytes, tree_size_bytes

GiB = 1024**3


def fmt_bytes(n: float) -> str:
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(n) < 1024 or unit == "TiB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{int(n)} B"
        n /= 1024
    return f"{n:.1f} TiB"  # pragma: no cover


@dataclass(frozen=True)
class DiskCheck:
    free_bytes: int
    required_bytes: int
    reserve_bytes: int
    ok: bool
    message: str


def disk_preflight(evidence_dir: Path, storage: StorageConfig, *, free: int | None = None) -> DiskCheck:
    """Refuse to start unless free space ≥ quota × multiplier and ≥ reserve (NFR-05)."""
    avail = free_bytes(evidence_dir) if free is None else free
    required = max(
        int(storage.assessment_quota_bytes * storage.preflight_free_multiplier), storage.free_space_reserve_bytes
    )
    ok = avail >= required
    msg = (
        f"free {fmt_bytes(avail)}; required {fmt_bytes(required)} "
        f"(quota {fmt_bytes(storage.assessment_quota_bytes)} × {storage.preflight_free_multiplier:g}, "
        f"reserve {fmt_bytes(storage.free_space_reserve_bytes)})"
    )
    return DiskCheck(avail, required, storage.free_space_reserve_bytes, ok, msg)


def require_disk(evidence_dir: Path, storage: StorageConfig, *, free: int | None = None) -> DiskCheck:
    check = disk_preflight(evidence_dir, storage, free=free)
    if not check.ok:
        raise InsufficientStorage(
            f"insufficient free disk space to start an assessment: {check.message}. Free space or lower "
            "storage.assessment_quota_bytes; SAFE never deletes unrelated data to make room."
        )
    return check


def below_reserve(evidence_dir: Path, storage: StorageConfig, *, free: int | None = None) -> bool:
    avail = free_bytes(evidence_dir) if free is None else free
    return avail < storage.free_space_reserve_bytes


class QuotaExceeded(InsufficientStorage):
    code = "storage_quota_exceeded"


class QuotaTracker:
    """Tracks bytes written for one assessment; raises before the quota would be exceeded."""

    def __init__(self, assessment_dir: Path, quota_bytes: int):
        self.quota = quota_bytes
        self._used = tree_size_bytes(assessment_dir)
        self._lock = threading.Lock()

    @property
    def used(self) -> int:
        return self._used

    def charge(self, n: int) -> None:
        with self._lock:
            if self._used + n > self.quota:
                raise QuotaExceeded(
                    f"assessment storage quota exceeded ({fmt_bytes(self._used + n)} > {fmt_bytes(self.quota)})"
                )
            self._used += n
