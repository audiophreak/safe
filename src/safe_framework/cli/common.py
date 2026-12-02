"""Shared CLI helpers (output, error mapping, engine access)."""

from __future__ import annotations

import json
from collections.abc import Callable
from functools import wraps
from typing import Annotated, Any, TypeVar

import typer

from safe_framework.engine import controller
from safe_framework.errors import ExitCode, SafeError
from safe_framework.redaction import redact

JsonOpt = Annotated[bool, typer.Option("--json", help="Machine-readable JSON output on stdout.")]
F = TypeVar("F", bound=Callable[..., Any])
FINAL = {"COMPLETED", "COMPLETED_WITH_LIMITATIONS", "FAILED", "INTERRUPTED", "STOPPED"}


class Ctx:
    state_dir: str | None = None
    evidence_dir: str | None = None


CTX = Ctx()


def out(data: Any, as_json: bool, human: Callable[[Any], None] | None = None) -> None:
    if as_json:
        typer.echo(json.dumps(redact(data), indent=2, sort_keys=True, default=str))
    elif human is not None:
        human(data)
    else:
        typer.echo(json.dumps(redact(data), indent=2, sort_keys=True, default=str))


def handle[F: Callable[..., Any]](fn: F) -> F:
    """Map SafeError to documented exit codes; never print stack traces or secrets."""

    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        as_json = bool(kwargs.get("as_json", False))
        try:
            return fn(*args, **kwargs)
        except SafeError as exc:
            err = redact(exc.to_dict())
            if as_json:
                typer.echo(json.dumps({"error": err}, indent=2))
            else:
                typer.echo(f"error [{err['code']}]: {err['message']}", err=True)
            raise typer.Exit(int(exc.exit_code)) from None
        except KeyboardInterrupt:
            typer.echo("interrupted (the assessment itself keeps running unless it was a foreground run)", err=True)
            raise typer.Exit(int(ExitCode.INTERRUPTED)) from None

    return wrapper  # type: ignore[return-value]


def engine() -> controller.Engine:
    return controller.open_engine(CTX.state_dir, CTX.evidence_dir)
