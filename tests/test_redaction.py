"""Sensitive-data redaction applied to events, logs, API errors and CLI output."""

from __future__ import annotations

import os

from safe_framework.redaction import REDACTED, redact, redact_text
from tests.synthetic_secrets import assemble

GH = assemble("ghp_", "a" * 36)
ANT = assemble("sk-ant-", "b" * 30)
AWS = assemble("AKIA", "C" * 16)


def test_known_secret_formats_redacted() -> None:
    text = f"token {GH} key {ANT} aws {AWS} Authorization: Bearer abcdefghijklmnop"
    out = redact_text(text)
    for secret in (GH, ANT, AWS, "abcdefghijklmnop"):
        assert secret not in out
    assert REDACTED in out


def test_safe_tokens_and_url_tokens_redacted() -> None:
    tok = assemble("safel_", "x" * 43)
    assert tok not in redact_text(f"http://127.0.0.1:48765/auth/launch#t={tok}")
    assert "secretvalue" not in redact_text("https://x.test/cb?access_token=secretvalue&a=1")
    assert "hunter22hunter" not in redact_text("password = 'hunter22hunter'")


def test_private_key_block_redacted() -> None:
    marker = "PRIVATE" + " KEY"  # assembled at run time so the repository holds no key-like literal
    block = f"-----BEGIN OPENSSH {marker}-----\nabc\n-----END OPENSSH {marker}-----"
    assert "abc" not in redact_text(block)


def test_home_paths_replaced() -> None:
    home = os.path.expanduser("~")
    other = "/Users/" + "someoneelse"  # assembled at run time (public-release check)
    out = redact_text(f"{home}/Projects/app and {other}/x")
    assert home not in out
    assert "someoneelse" not in out
    assert out.startswith("~/Projects/app")


def test_sensitive_keys_and_nesting() -> None:
    data = {
        "password": "p",
        "api_key": "k",
        "nested": {"cookie": "c", "count": 3, "ok": True},
        "list": [GH, {"Authorization": "x"}],
        "csrf_token": None,
    }
    out = redact(data)
    assert out["password"] == REDACTED and out["api_key"] == REDACTED
    assert out["nested"]["cookie"] == REDACTED and out["nested"]["count"] == 3
    assert out["list"][0] == REDACTED and out["list"][1]["Authorization"] == REDACTED
    assert out["csrf_token"] is None


def test_bounds() -> None:
    assert "truncated" in redact_text("y" * 10_000)
    deep: dict[str, object] = {}
    cur = deep
    for _ in range(20):
        nxt: dict[str, object] = {}
        cur["k"] = nxt
        cur = nxt
    assert "depth limit" in str(redact(deep))
    assert len(redact(list(range(500)))) == 201


def test_safe_non_secret_config_keys_stay_visible() -> None:
    out = redact(
        {
            "metered_authorization_usd": "0",
            "api_key_env": "ANTHROPIC_API_KEY",
            "api_key": "abc123xyz",
            "authorization": "Bearer abcdefghijklmnopqrstuv",
        }
    )
    assert out["metered_authorization_usd"] == "0" and out["api_key_env"] == "ANTHROPIC_API_KEY"
    assert out["api_key"] == "[REDACTED]" and out["authorization"] == "[REDACTED]"
