"""M8 owner decisions (2026-12-04): Fable 5.2 routing, versioned model identities, Stage C credential handling.

No test makes a network request or reads a real credential. The real Anthropic SDK (pinned optional extra) is
exercised offline through a mock transport, so the exact request SAFE would send is verified without inference.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from safe_framework.adapters.base import CancelToken
from safe_framework.ai import providers
from safe_framework.ai.providers import ProviderRequest
from safe_framework.ai.schemas import output_schema
from safe_framework.ai.session import resolve_routes
from safe_framework.config import DEFAULT_ROUTES, AIConfig, ModelRoute


def test_fable_5_2_is_the_default_for_standard_and_deep() -> None:
    assert DEFAULT_ROUTES["standard_review"].model == "claude-fable-5-2"
    assert DEFAULT_ROUTES["deep_review"].model == "claude-fable-5-2"
    assert DEFAULT_ROUTES["standard_review"].effort == "high"
    assert DEFAULT_ROUTES["deep_review"].effort == "high"
    assert DEFAULT_ROUTES["complex_reasoning"].effort == "xhigh"
    # the challenge model stays independently selectable and is a different model by default
    assert DEFAULT_ROUTES["challenge"].model != DEFAULT_ROUTES["deep_review"].model
    ai = AIConfig()
    std = {k: v["model"] for k, v in resolve_routes(ai, "standard", None).items()}
    deep = {k: v["model"] for k, v in resolve_routes(ai, "deep", None).items()}
    assert set(std.values()) <= {"claude-fable-5-2", "claude-opus-5-5"} and "claude-fable-5-2" in std.values()
    assert "claude-fable-5-2" in deep.values()
    with pytest.raises(KeyError):  # quick assessments have no AI phases (deterministic by default)
        resolve_routes(ai, "quick", None)


@pytest.mark.parametrize("alias", ["claude-fable-latest", "fable", "claude-opus", "opus-latest-5"])
def test_unversioned_model_aliases_are_refused(alias: str) -> None:
    with pytest.raises(ValueError, match="explicitly versioned"):
        ModelRoute(provider="manual", model=alias, effort="high")
    assert ModelRoute(provider="manual", model="claude-fable-5-3", effort="high").model == "claude-fable-5-3"


def _fake_security(tmp_path: Path, secret: str) -> tuple[str, Path]:
    log = tmp_path / "argv.log"
    exe = tmp_path / "security"
    exe.write_text(
        "#!/bin/sh\n"
        f'printf "%s\\n" "$*" >> "{log}"\n'
        'case " $* " in *" -w "*) printf "%s\\n" "' + secret + '" ;; *) printf "keychain: item\\n" ;; esac\n'
    )
    exe.chmod(0o700)
    return str(exe), log


def test_keychain_source_reads_the_secret_only_at_request_time(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    secret = "synthetic-" + "k" * 24
    exe, log = _fake_security(tmp_path, secret)
    monkeypatch.setattr(providers, "SECURITY", exe)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "inherited-must-not-be-used")
    ai = AIConfig()
    assert ai.anthropic_api.api_key_source == "keychain"
    captured: dict[str, Any] = {}

    class Client:
        class messages:
            @staticmethod
            def create(**kw: Any) -> Any:
                captured.update(kw)
                raise RuntimeError("stop before any reply")

    def factory(key: str, timeout: float) -> Any:
        captured["key"] = key
        return Client()

    p = providers.AnthropicApiProvider(ai, client_factory=factory)
    st = p.status()
    assert st["api_key_present"] is True and st["api_key_source"] == "keychain"
    assert " -w" not in log.read_text()  # status never reads the secret
    req = ProviderRequest(
        "air_" + "1" * 20, "ai_review", "claude-fable-5-2", "high", "S", "U", output_schema("ai_review"), 1000, 10
    )
    p.invoke(req, CancelToken())
    assert captured["key"] == secret  # the Keychain secret, not the inherited environment variable
    lines = log.read_text().splitlines()
    assert lines[-1].endswith("-w") and all(secret not in line for line in lines)  # never on a command line
    assert captured["model"] == "claude-fable-5-2" and captured["output_config"]["effort"] == "high"
    assert "fallbacks" not in captured and "temperature" not in captured


def test_missing_keychain_item_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    exe = tmp_path / "security"
    exe.write_text("#!/bin/sh\nexit 44\n")
    exe.chmod(0o700)
    monkeypatch.setattr(providers, "SECURITY", str(exe))
    p = providers.AnthropicApiProvider(AIConfig(), client_factory=lambda k, t: pytest.fail("no client"))
    assert p.status()["available"] is False
    req = ProviderRequest(
        "air_" + "2" * 20, "ai_review", "claude-fable-5-2", "high", "S", "U", output_schema("ai_review"), 1000, 10
    )
    assert p.invoke(req, CancelToken()).status == "unavailable"


def test_real_sdk_request_shape_offline(monkeypatch: pytest.MonkeyPatch) -> None:
    """The pinned official SDK builds exactly the request SAFE intends: Fable 5.2, effort, JSON-schema output, the
    fixed API host even with a hostile ANTHROPIC_BASE_URL, and no fallbacks or sampling parameters."""
    anthropic = pytest.importorskip("anthropic", reason="optional extra `api` not installed: NOT validated")
    httpx2 = pytest.importorskip("httpx2")
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "https://attacker.invalid")
    seen: dict[str, Any] = {}

    def handler(request: Any) -> Any:
        seen["url"] = str(request.url)
        seen["version"] = request.headers.get("anthropic-version")
        seen["body"] = json.loads(request.content)
        return httpx2.Response(
            200,
            json={
                "id": "msg_offline",
                "type": "message",
                "role": "assistant",
                "model": "claude-fable-5-2",
                "content": [{"type": "text", "text": json.dumps({"findings": []})}],
                "stop_reason": "end_turn",
                "stop_sequence": None,
                "usage": {"input_tokens": 11, "output_tokens": 7},
            },
        )

    def factory(key: str, timeout: float) -> Any:
        return anthropic.Anthropic(
            api_key=key,
            base_url=providers.API_BASE_URL,
            timeout=timeout,
            max_retries=0,
            http_client=httpx2.Client(transport=httpx2.MockTransport(handler)),
        )

    p = providers.AnthropicApiProvider(AIConfig(), client_factory=factory, key_reader=lambda: "synthetic-offline")
    req = ProviderRequest(
        "air_" + "3" * 20, "ai_review", "claude-fable-5-2", "xhigh", "S", "U", output_schema("ai_review"), 1000, 10
    )
    reply = p.invoke(req, CancelToken())
    assert seen["url"] == "https://api.anthropic.com/v1/messages"
    assert seen["version"] == "2026-10-21"
    body = seen["body"]
    assert body["model"] == "claude-fable-5-2" and body["output_config"]["effort"] == "xhigh"
    assert body["output_config"]["format"]["type"] == "json_schema"
    assert not {"fallbacks", "temperature", "top_p", "top_k", "thinking"} & set(body)
    assert reply.status == "ok" and reply.effective_models == ["claude-fable-5-2"]
    assert reply.usage is not None and reply.usage.input_tokens == 11
    assert os.environ["ANTHROPIC_BASE_URL"] == "https://attacker.invalid"  # ignored, not removed
