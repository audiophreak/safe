"""Public-release disclosure checker (PUB-02; threat-model abuse case 10)."""

from __future__ import annotations

import importlib.util
import io
import sys
import zipfile
from pathlib import Path
from types import ModuleType

import pytest

TOOL = Path(__file__).resolve().parent.parent / "tools" / "public_release_check.py"


@pytest.fixture(scope="module")
def prc() -> ModuleType:
    spec = importlib.util.spec_from_file_location("public_release_check", TOOL)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["public_release_check"] = mod  # dataclasses need the module registered
    spec.loader.exec_module(mod)
    return mod


def kinds(findings: list[object]) -> set[str]:
    return {f.kind for f in findings}  # type: ignore[attr-defined]


def test_planted_identifiers_and_secrets(prc: ModuleType) -> None:
    home = "/Users/" + "alice" + "/Projects/app"
    token = "ghp_" + "x" * 36
    safe_token = "safes_" + "y" * 43
    mail = "alice" + "@" + "gmail.com"
    text = f"path {home}\ntoken {token}\nsession {safe_token}\ncontact {mail}\nok /Users/example/x user@example.com\n"
    found = kinds(prc.scan_text("doc.md", text, prc.identifier_patterns({"hostname": "alices-mbp"})))
    assert {
        "home-directory-path",
        "secret-pattern:github-token",
        "secret-pattern:safe-minted-token",
        "email-address",
    } <= found
    assert not kinds(prc.scan_text("ok.md", "see /Users/example and test@example.invalid\n", []))


def test_local_identifier_classes(prc: ModuleType) -> None:
    pats = prc.identifier_patterns({"hostname": "Workstation-7", "username": "jdoe"})
    found = kinds(prc.scan_text("x.txt", "built on workstation-7 by jdoe\n", pats))
    assert found == {"local-identifier:hostname", "local-identifier:username"}


@pytest.mark.parametrize(
    "name",
    [
        "state.db",
        "state.db-wal",
        "x/state.db-shm",
        "run/service.json",
        "cli-token",
        "logs/service.log",
        "logs/runner-asm_abc123-e1.log",
        "evidence/x.json",
        ".env",
        ".env.local",
        "id.pem",
        ".coverage",
        "snapshot-manifest.json",
        ".venv/lib/x.py",
        "SecurityAssessments/a/b",
    ],
)
def test_forbidden_runtime_artifacts(prc: ModuleType, name: str) -> None:
    assert prc.forbidden_name(name)


@pytest.mark.parametrize(
    "name", ["src/safe_framework/store/db.py", ".env.example", "docs/local-api.md", "tests/test_store.py"]
)
def test_allowed_names(prc: ModuleType, name: str) -> None:
    assert not prc.forbidden_name(name)


def test_lockfile_absolute_paths(prc: ModuleType) -> None:
    bad = 'source = { editable = "/opt/build/project" }\n'
    assert "absolute-local-path-in-packaging-metadata" in kinds(prc.scan_text("uv.lock", bad, []))
    assert not kinds(prc.scan_text("uv.lock", 'source = { editable = "." }\n', []))


def test_artifact_scanning(prc: ModuleType, tmp_path: Path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("pkg/__init__.py", "x = 1\n")
        z.writestr("pkg/leak.txt", "/Users/" + "bob" + "/secret\n")
        z.writestr("pkg/state.db", "")
    (tmp_path / "pkg-0.1-py3-none-any.whl").write_bytes(buf.getvalue())
    found = kinds(prc.check_artifacts(tmp_path, []))
    assert {"home-directory-path", "forbidden-file"} <= found
    assert kinds(prc.check_artifacts(tmp_path / "missing", [])) == {"artifact-directory-missing"}


def test_generic_hostnames_are_not_identifiers(prc: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(prc.socket, "gethostname", lambda: "Mac.local")
    assert "hostname" not in prc.local_identifiers()
    monkeypatch.setattr(prc.socket, "gethostname", lambda: "alices-workstation.local")
    assert prc.local_identifiers()["hostname"] == "alices-workstation"
