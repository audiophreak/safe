"""Published examples must stay valid against the schemas."""

from __future__ import annotations

from pathlib import Path

import yaml

from safe_framework.config import parse_config
from safe_framework.policy.manifest import parse_manifest

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def test_config_example_is_valid() -> None:
    cfg = parse_config(yaml.safe_load((EXAMPLES / "config.example.yaml").read_text()))
    assert cfg.service.host == "127.0.0.1"
    assert cfg.ai.enabled_providers == ("fake", "manual")


def test_manifest_example_is_valid() -> None:
    m = parse_manifest(yaml.safe_load((EXAMPLES / "authorization-manifest.example.yaml").read_text()))
    assert m.dynamic_testing
    assert m.targets[0].base_url.startswith("http://127.0.0.1")
