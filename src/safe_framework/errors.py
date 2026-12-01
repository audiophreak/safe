"""Structured errors with stable codes, CLI exit codes and HTTP statuses.

Exit codes are documented in docs/cli-reference.md and are part of the public contract.
"""

from __future__ import annotations

from enum import IntEnum
from typing import Any, ClassVar


class ExitCode(IntEnum):
    OK = 0
    ERROR = 1
    USAGE = 2
    NOT_FOUND = 3
    AUTHORIZATION = 4
    PREREQUISITE = 5
    CONFLICT = 6
    ASSESSMENT_UNSUCCESSFUL = 7
    LIMITATIONS = 8
    INTERRUPTED = 130


class SafeError(Exception):
    """Base class. ``message`` must never contain secrets (it is shown to users and logged)."""

    code: ClassVar[str] = "error"
    exit_code: ClassVar[ExitCode] = ExitCode.ERROR
    http_status: ClassVar[int] = 500

    def __init__(self, message: str, *, code: str | None = None, details: dict[str, Any] | None = None):
        super().__init__(message)
        self.message = message
        self.error_code = code or self.code
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"code": self.error_code, "message": self.message}
        if self.details:
            out["details"] = self.details
        return out


class ValidationFailed(SafeError):
    code = "validation_error"
    exit_code = ExitCode.USAGE
    http_status = 400


class NotFound(SafeError):
    code = "not_found"
    exit_code = ExitCode.NOT_FOUND
    http_status = 404


class AuthorizationDenied(SafeError):
    code = "authorization_denied"
    exit_code = ExitCode.AUTHORIZATION
    http_status = 403


class PrerequisiteMissing(SafeError):
    code = "prerequisite_missing"
    exit_code = ExitCode.PREREQUISITE
    http_status = 412


class InsufficientStorage(PrerequisiteMissing):
    code = "insufficient_storage"
    http_status = 507


class Conflict(SafeError):
    code = "conflict"
    exit_code = ExitCode.CONFLICT
    http_status = 409


class InvalidTransition(Conflict):
    code = "invalid_transition"


class IntegrityViolation(Conflict):
    code = "integrity_violation"


class StateCorruption(SafeError):
    code = "state_corruption"
    exit_code = ExitCode.ERROR
    http_status = 500


class ContainmentViolation(AuthorizationDenied):
    code = "path_containment_violation"
