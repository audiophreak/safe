"""Synthetic, secret-shaped test values are assembled at run time.

Writing them as concatenated literals (``"gh" + "p_" + "..."``) keeps the *source* free of contiguous
token shapes, but CPython constant-folds such expressions: the compiled ``__pycache__/*.pyc`` then contains
the full token, and secret scanners that read the working directory (correctly) report it. ``assemble`` is a
call, which is never folded, so neither the source nor the bytecode contains a contiguous secret-shaped value.
The disclosure check (``tools/public_release_check.py``) enforces this on every compiled constant.
"""

from __future__ import annotations


def assemble(*parts: str) -> str:
    """Join parts at run time (not a compile-time constant)."""
    return "".join(parts)
