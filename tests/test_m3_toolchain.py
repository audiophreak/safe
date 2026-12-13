"""Scanner installation and discovery (supply-chain paths), fully offline.

Downloads go through an injected httpx transport; installs use prepared archives. Covers redirect
and host checks, size caps, hash mismatches, archive safety, receipts, quarantine and tamper
detection. No network access and no real tool is touched.
"""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from pathlib import Path
from typing import Any

import httpx
import pytest

from safe_framework.errors import AuthorizationDenied, ValidationFailed
from safe_framework.paths import Layout
from safe_framework.scanners import toolchain as tc
from safe_framework.scanners.interop import import_sarif

HOSTS = ("github.com", "release-assets.githubusercontent.com")


def _transport(routes: dict[str, httpx.Response]) -> httpx.MockTransport:
    def handler(req: httpx.Request) -> httpx.Response:
        return routes.get(str(req.url), httpx.Response(404))

    return httpx.MockTransport(handler)


def test_download_follows_only_allowlisted_https_redirects(tmp_path: Path) -> None:
    ok = {
        "https://github.com/a": httpx.Response(
            302, headers={"location": "https://release-assets.githubusercontent.com/b"}
        ),
        "https://release-assets.githubusercontent.com/b": httpx.Response(200, content=b"payload"),
    }
    d = tc.download("https://github.com/a", tmp_path / "f", hosts=HOSTS, max_bytes=100, transport=_transport(ok))
    assert d.sha256 == hashlib.sha256(b"payload").hexdigest() and d.final_url.endswith("/b")
    evil = {"https://github.com/a": httpx.Response(302, headers={"location": "https://evil.example/b"})}
    with pytest.raises(AuthorizationDenied):
        tc.download("https://github.com/a", tmp_path / "g", hosts=HOSTS, max_bytes=100, transport=_transport(evil))
    downgrade = {"https://github.com/a": httpx.Response(302, headers={"location": "http://github.com/b"})}
    with pytest.raises(AuthorizationDenied):
        tc.download("https://github.com/a", tmp_path / "h", hosts=HOSTS, max_bytes=100, transport=_transport(downgrade))
    with pytest.raises(AuthorizationDenied):
        tc.download("http://github.com/a", tmp_path / "i", hosts=HOSTS, max_bytes=100, transport=_transport(ok))


def test_download_size_cap_and_errors(tmp_path: Path) -> None:
    big = {"https://github.com/a": httpx.Response(200, content=b"x" * 200)}
    with pytest.raises(ValidationFailed, match="size"):
        tc.download("https://github.com/a", tmp_path / "f", hosts=HOSTS, max_bytes=100, transport=_transport(big))
    loop = {"https://github.com/a": httpx.Response(302, headers={"location": "https://github.com/a"})}
    with pytest.raises(Exception, match="redirect"):
        tc.download("https://github.com/a", tmp_path / "g", hosts=HOSTS, max_bytes=100, transport=_transport(loop))
    with pytest.raises(Exception, match="HTTP 404"):
        tc.download("https://github.com/missing", tmp_path / "h", hosts=HOSTS, max_bytes=100, transport=_transport({}))


def _tar(members: list[tuple[str, bytes | None, str]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, data, kind in members:
            info = tarfile.TarInfo(name)
            if kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                t.addfile(info)
            else:
                info.size = len(data or b"")
                info.mode = 0o755
                t.addfile(info, io.BytesIO(data or b""))
    return buf.getvalue()


def test_archive_extraction_is_safe(tmp_path: Path) -> None:
    good = tmp_path / "good.tgz"
    good.write_bytes(_tar([("tool", b"bin", "file"), ("link", None, "symlink"), ("README", b"r", "file")]))
    assert tc.extract_members(good, tmp_path / "x", wanted=("tool",), prefixes=(), max_total=10_000) == ["tool"]
    assert not (tmp_path / "x" / "link").exists()  # links are never extracted
    bad = tmp_path / "bad.tgz"
    bad.write_bytes(_tar([("../escape", b"x", "file")]))
    with pytest.raises(ValidationFailed, match="unsafe path"):
        tc.extract_members(bad, tmp_path / "y", wanted=(), prefixes=("",), max_total=10_000)
    bomb = tmp_path / "bomb.tgz"
    bomb.write_bytes(_tar([("tool", b"x" * 5000, "file")]))
    with pytest.raises(ValidationFailed, match="size limit"):
        tc.extract_members(bomb, tmp_path / "z", wanted=("tool",), prefixes=(), max_total=100)
    with pytest.raises(ValidationFailed, match="lacks"):
        tc.extract_members(good, tmp_path / "w", wanted=("missing",), prefixes=(), max_total=10_000)


@pytest.fixture
def layout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Layout:
    monkeypatch.setenv(tc.ENV_TOOLS_DIR, str(tmp_path / "tools"))
    return Layout(tmp_path / "state", tmp_path / "ev")


def _spec(data: bytes, **over: Any) -> tc.ToolSpec:
    base: dict[str, Any] = {
        "id": "demo",
        "title": "Demo",
        "version": "1.0",
        "licence": "MIT",
        "kind": "archive",
        "source_url": "https://github.com/demo.tgz",
        "expected_sha256": hashlib.sha256(data).hexdigest(),
        "publisher_integrity": "test",
        "executable": "demo",
        "archive_members": ("demo",),
        "network": "none",
    }
    base.update(over)
    return tc.ToolSpec.model_validate(base)


def _fake_download(payload: bytes):  # type: ignore[no-untyped-def]
    def dl(url: str, dest: Path, **_: Any) -> tc.Download:
        dest.write_bytes(payload)
        return tc.Download(dest, hashlib.sha256(payload).hexdigest(), len(payload), url, {})

    return dl


def test_install_verifies_hash_records_receipt_and_detects_tampering(
    layout: Layout, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = _tar([("demo", b"#!binary", "file")])
    manifest = tc.ToolManifest(manifest_version=1, tools=(), data=(), hosts=HOSTS)
    monkeypatch.setattr(tc, "download", _fake_download(payload))
    spec = _spec(payload)
    res = tc.install_tool(layout, spec, manifest)
    assert res["status"] == "installed"
    assert tc.install_tool(layout, spec, manifest)["status"] == "already_installed"  # never overwritten
    status, tool = tc.discover(layout, spec)
    assert status.available and tool is not None
    receipt = json.loads((tool.root / "receipt.json").read_text())
    assert receipt["download_sha256"] == spec.expected_sha256 and receipt["executable_sha256"]
    tool.executable.write_bytes(b"#!tampered")
    status, tool2 = tc.discover(layout, spec)
    assert not status.available and "hash differs" in status.reason and tool2 is None


def test_install_refuses_wrong_hash_and_quarantines(layout: Layout, monkeypatch: pytest.MonkeyPatch) -> None:
    payload = _tar([("demo", b"#!binary", "file")])
    manifest = tc.ToolManifest(manifest_version=1, tools=(), data=(), hosts=HOSTS)
    monkeypatch.setattr(tc, "download", _fake_download(payload))
    with pytest.raises(ValidationFailed, match="differs from the manifest"):
        tc.install_tool(layout, _spec(b"other"), manifest)
    root = tc.tools_dir(layout)
    assert not (root / "demo" / "1.0").exists()
    assert len(list((root / ".quarantine").iterdir())) == 1


def test_discovery_reports_missing_and_broken_installs(layout: Layout) -> None:
    spec = _spec(b"x")
    assert not tc.discover(layout, spec)[0].available
    d = tc.install_dir(tc.tools_dir(layout), "demo", "1.0")
    d.mkdir(parents=True)
    assert "receipt" in tc.discover(layout, spec)[0].reason
    (d / "receipt.json").write_text(json.dumps({"executable": "bin/demo", "executable_sha256": "0" * 64}))
    assert "missing" in tc.discover(layout, spec)[0].reason


def test_osv_database_md5_must_match(layout: Layout, monkeypatch: pytest.MonkeyPatch) -> None:
    import base64

    def dl(url: str, dest: Path, **_: Any) -> tc.Download:
        dest.write_bytes(b"zip")
        good = base64.b64encode(hashlib.md5(b"zip", usedforsecurity=False).digest()).decode()
        md5 = good if "PyPI" in url else "AAAA"
        return tc.Download(dest, hashlib.sha256(b"zip").hexdigest(), 3, url, {"x-goog-hash": f"crc32c=x,md5={md5}"})

    monkeypatch.setattr(tc, "download", dl)
    manifest = tc.ToolManifest(manifest_version=1, tools=(), data=(), hosts=("osv.example",))
    ok = tc.DataSpec(
        id="osv-db",
        title="t",
        version="snapshot",
        licence="CC",
        kind="osv-db",
        source_url="https://osv.example",
        publisher_integrity="md5",
        max_bytes=4096,
        ecosystems=("PyPI",),
    )
    assert tc.install_data(layout, ok, manifest)["status"] == "installed"
    bad = ok.model_copy(update={"ecosystems": ("npm",)})
    with pytest.raises(ValidationFailed, match="MD5"):
        tc.install_data(layout, bad, manifest)


def test_inventory_lists_every_pinned_item(layout: Layout) -> None:
    inv = tc.inventory(layout)
    assert {t["tool_id"] for t in inv["tools"]} == {t.id for t in tc.load_manifest().tools}
    assert all(not t["available"] for t in inv["tools"]) and inv["manifest_sha256"]


def test_sarif_import_rejects_oversized_and_non_json(layout: Layout) -> None:
    with pytest.raises(ValidationFailed, match="size"):
        import_sarif(layout, b"x" * (64 * 1024 * 1024 + 1), source_name="big.sarif")
    with pytest.raises(ValidationFailed, match="JSON"):
        import_sarif(layout, b"\xff\xfe not json", source_name="bad.sarif")


def test_python_tool_with_changed_base_interpreter_is_not_verified(layout: Layout, tmp_path: Path) -> None:
    """1.2.0 (R6): a venv whose base interpreter changed after installation (e.g. a Homebrew Python patch upgrade)
    cannot run inside the scanner sandbox, so it must never be reported as installed and verified."""
    import os

    spec = next(t for t in tc.load_manifest().tools if t.kind == "python")
    d = tc.install_dir(tc.tools_dir(layout), spec.id, spec.version)
    (d / "venv" / "bin").mkdir(parents=True)
    new_python = tmp_path / "python@3.14" / "3.14.11" / "bin" / "python3.14"
    new_python.parent.mkdir(parents=True)
    new_python.write_bytes(b"interpreter")
    os.symlink(new_python, d / "venv" / "bin" / "python")
    req = (tc.resources.files("safe_framework.scanners") / "requirements" / str(spec.requirements)).read_bytes()
    receipt = {
        "executable": "venv/bin/python",
        "python": str(tmp_path / "python@3.14" / "3.14.10" / "bin" / "python3.14"),
        "requirements_sha256": hashlib.sha256(req).hexdigest(),
    }
    (d / "receipt.json").write_text(json.dumps(receipt))
    status, tool = tc.discover(layout, spec)
    assert tool is None and not status.available
    assert "base Python interpreter changed" in status.reason and "3.14.10" in status.reason
    assert f"safe tools install {spec.id}" in status.reason
    receipt["python"] = os.path.realpath(new_python)
    (d / "receipt.json").write_text(json.dumps(receipt))
    status, tool = tc.discover(layout, spec)
    assert status.available and tool is not None
