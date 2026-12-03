"""Configuration and schema validation (typed config, loopback-only bind, billing invariants)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from safe_framework.config import SafeConfig, load_config, parse_config, write_default_config
from safe_framework.errors import ValidationFailed
from safe_framework.fsutil import UnsafePath


def test_defaults_are_conservative() -> None:
    cfg = SafeConfig()
    assert cfg.service.host == "127.0.0.1"
    assert cfg.service.port == 48765
    assert cfg.concurrency.max_deep_assessments == 1
    assert cfg.concurrency.max_concurrent_assessments == 2
    assert cfg.storage.assessment_quota_bytes == 10 * 1024**3
    assert cfg.storage.preflight_free_multiplier == 2.0
    assert cfg.ai.enabled_providers == ("fake", "manual")
    assert cfg.ai.allow_model_substitution is False
    assert cfg.ai.allow_paid_fallback is False


@pytest.mark.parametrize(
    "host", ["0.0.0.0", "192.168.1.10", "localhost", "::", "10.0.0.1", "example.test", "127.0.0.2"]
)
def test_non_loopback_bind_refused(host: str) -> None:
    with pytest.raises(ValidationFailed, match=r"service\.host"):
        parse_config({"service": {"host": host}})


@pytest.mark.parametrize("host", ["127.0.0.1", "::1"])
def test_loopback_literals_accepted(host: str) -> None:
    assert parse_config({"service": {"host": host}}).service.host == host


@pytest.mark.parametrize(
    "data",
    [
        {"unknown": 1},
        {"service": {"port": 80}},
        {"service": {"port": 70000}},
        {"schema_version": 2},
        {"storage": {"assessment_quota_bytes": 10}},
        {"concurrency": {"workers_per_runner": 0}},
        {"supervision": {"grace_seconds": 0}},
        {"simulation": {"faults": {"x/u01": "explode"}}},
        {"ai": {"allow_model_substitution": True}},
        {"ai": {"allow_paid_fallback": True}},
        ["not", "a", "mapping"],
    ],
)
def test_invalid_configuration_rejected(data: object) -> None:
    with pytest.raises(ValidationFailed):
        parse_config(data)


def test_paid_usage_requires_limit_and_owner_record() -> None:
    with pytest.raises(ValidationFailed, match="spend_limit_usd"):
        parse_config({"ai": {"billing": {"x": {"billing_kind": "api_metered", "paid_usage_authorized": True}}}})
    with pytest.raises(ValidationFailed, match="authorized_by"):
        parse_config(
            {
                "ai": {
                    "billing": {
                        "x": {"billing_kind": "usage_credits", "paid_usage_authorized": True, "spend_limit_usd": "5"}
                    }
                }
            }
        )
    ok = parse_config(
        {
            "ai": {
                "billing": {
                    "x": {
                        "billing_kind": "api_metered",
                        "paid_usage_authorized": True,
                        "spend_limit_usd": "5",
                        "authorized_by": "owner",
                        "authorized_at": "2026-12-01",
                    }
                }
            }
        }
    )
    assert ok.ai.billing["x"].limit_enforcement == "none"  # never assumed provider-enforced


def test_config_file_must_be_private(tmp_path: Path) -> None:
    p = tmp_path / "config.yaml"
    p.write_text("schema_version: 1\n")
    p.chmod(0o644)
    with pytest.raises(UnsafePath):
        load_config(p)
    p.chmod(0o600)
    assert load_config(p).schema_version == 1


def test_config_symlink_refused(tmp_path: Path) -> None:
    real = tmp_path / "real.yaml"
    real.write_text("schema_version: 1\n")
    real.chmod(0o600)
    link = tmp_path / "config.yaml"
    os.symlink(real, link)
    with pytest.raises(UnsafePath):
        load_config(link)


def test_config_invalid_yaml_and_size(tmp_path: Path) -> None:
    p = tmp_path / "config.yaml"
    p.write_text("service: [unclosed\n")
    p.chmod(0o600)
    with pytest.raises(ValidationFailed, match="YAML"):
        load_config(p)
    p.write_text("# " + "x" * 300_000)
    with pytest.raises(ValidationFailed, match="too large"):
        load_config(p)


def test_missing_config_yields_defaults(tmp_path: Path) -> None:
    assert load_config(tmp_path / "absent.yaml") == SafeConfig()


def test_default_config_file_roundtrip(tmp_path: Path) -> None:
    p = tmp_path / "config.yaml"
    write_default_config(p)
    assert (p.stat().st_mode & 0o777) == 0o600
    assert load_config(p).service.port == 48765


def test_config_hash_is_stable() -> None:
    assert SafeConfig().sha256() == SafeConfig().sha256()
    assert SafeConfig().sha256() != parse_config({"service": {"port": 48766}}).sha256()
