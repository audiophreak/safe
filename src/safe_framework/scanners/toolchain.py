"""Scanner installation management, discovery and capability reporting (M3; D4).

Tools come only from the committed manifest (``scanners/tools.yaml``): official sources, exact
versions, publisher SHA-256. Installation is an explicit owner action (``safe tools install``):

* HTTPS only, from the manifest's host allowlist; every redirect hop is re-checked;
* streamed to a staging file with a size cap, hashed, and refused on any mismatch;
* archives are extracted member by member (regular files only, no links, no absolute or ``..``
  paths, size-capped) and only the listed members are kept;
* Python tools get a dedicated relocatable virtual environment built with ``uv`` from a
  hash-locked requirements file (``--require-hashes``, wheels only, no cache, no build scripts);
* the finished directory is renamed into ``<tools>/<id>/<version>`` and a receipt records the
  source, hashes and size; an existing install is never overwritten; failures are quarantined.

Discovery re-hashes the installed executable against the receipt, so a modified tool is reported
unavailable rather than run.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import secrets
import shutil
import subprocess
import sys
import tarfile
import time
from collections.abc import Iterator
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urljoin, urlsplit

import httpx
import yaml
from pydantic import Field

from safe_framework.errors import AuthorizationDenied, NotFound, PrerequisiteMissing, SafeError, ValidationFailed
from safe_framework.fsutil import atomic_write_private, ensure_private_dir, fsync_dir
from safe_framework.paths import Layout
from safe_framework.schemas.common import Sha256Hex, StrictModel, canonical_json
from safe_framework.timeutil import now_iso
from safe_framework.version import __version__

ENV_TOOLS_DIR = "SAFE_TOOLS_DIR"
MAX_REDIRECTS = 5
USER_AGENT = f"SAFE-tool-installer/{__version__}"
TIMEOUT = httpx.Timeout(120.0, connect=15.0)


class ToolSpec(StrictModel):
    id: str = Field(pattern=r"^[a-z][a-z0-9-]{1,40}$")
    title: str
    version: str = Field(pattern=r"^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$")
    licence: str
    kind: Literal["archive", "binary", "python"]
    source_url: str | None = Field(default=None, pattern=r"^https://\S+$")
    expected_sha256: Sha256Hex | None = None
    publisher_integrity: str
    max_bytes: int = Field(default=134_217_728, ge=1024)
    executable: str | None = None
    archive_members: tuple[str, ...] = ()
    requirements: str | None = None
    module: str | None = None
    #: ``package.module:function`` entry point, called directly (avoids shell-based launcher scripts).
    entry: str | None = Field(default=None, pattern=r"^[A-Za-z_][\w.]*:[A-Za-z_]\w*$")
    disciplines: tuple[str, ...] = ()
    network: str


class DataSpec(StrictModel):
    id: str = Field(pattern=r"^[a-z][a-z0-9-]{1,40}$")
    title: str
    version: str
    licence: str
    kind: Literal["archive", "files", "osv-db"]
    source_url: str | None = Field(default=None, pattern=r"^https://\S+$")
    expected_sha256: Sha256Hex | None = None
    publisher_integrity: str
    max_bytes: int = Field(ge=1024)
    archive_prefixes: tuple[str, ...] = ()
    files: dict[str, str] = Field(default_factory=dict)
    ecosystems: tuple[str, ...] = ()


class ToolManifest(StrictModel):
    manifest_version: Literal[1]
    tools: tuple[ToolSpec, ...]
    data: tuple[DataSpec, ...]
    hosts: tuple[str, ...]

    def tool(self, tool_id: str) -> ToolSpec:
        for t in self.tools:
            if t.id == tool_id:
                return t
        raise NotFound(f"no tool {tool_id!r} in the SAFE tool manifest", code="tool_unknown")

    def data_item(self, data_id: str) -> DataSpec:
        for d in self.data:
            if d.id == data_id:
                return d
        raise NotFound(f"no data item {data_id!r} in the SAFE tool manifest", code="tool_unknown")


def load_manifest() -> ToolManifest:
    text = (resources.files("safe_framework.scanners") / "tools.yaml").read_text(encoding="utf-8")
    return ToolManifest.model_validate(yaml.safe_load(text))


def manifest_sha256() -> str:
    data = (resources.files("safe_framework.scanners") / "tools.yaml").read_bytes()
    return hashlib.sha256(data).hexdigest()


def tools_dir(layout: Layout) -> Path:
    env = os.environ.get(ENV_TOOLS_DIR)
    return Path(env).expanduser() if env else layout.state_dir / "tools"


# ----------------------------------------------------------------------------- downloading


@dataclass(frozen=True)
class Download:
    path: Path
    sha256: str
    size: int
    final_url: str
    headers: dict[str, str]


def _check_url(url: str, hosts: tuple[str, ...]) -> None:
    p = urlsplit(url)
    if p.scheme != "https" or p.hostname not in hosts or p.username or p.password or p.port not in (None, 443):
        raise AuthorizationDenied(f"download host {p.hostname!r} is not on the SAFE tool allowlist")


def download(
    url: str, dest: Path, *, hosts: tuple[str, ...], max_bytes: int, transport: httpx.BaseTransport | None = None
) -> Download:
    """Stream ``url`` to ``dest`` (new private file), following re-checked redirects."""
    current = url
    with httpx.Client(timeout=TIMEOUT, follow_redirects=False, trust_env=False, transport=transport) as http:
        for _ in range(MAX_REDIRECTS + 1):
            _check_url(current, hosts)
            with http.stream("GET", current, headers={"User-Agent": USER_AGENT}) as resp:
                if resp.status_code in (301, 302, 303, 307, 308):
                    loc = resp.headers.get("location")
                    if not loc:
                        raise SafeError("redirect without location", code="download_failed")
                    current = urljoin(current, loc)
                    continue
                if resp.status_code != 200:
                    raise SafeError(f"download failed with HTTP {resp.status_code}", code="download_failed")
                declared = resp.headers.get("content-length")
                if declared and declared.isdigit() and int(declared) > max_bytes:
                    raise ValidationFailed("download exceeds the size limit")
                h = hashlib.sha256()
                size = 0
                fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
                with os.fdopen(fd, "wb") as fh:
                    for chunk in resp.iter_bytes(1 << 20):
                        size += len(chunk)
                        if size > max_bytes:
                            raise ValidationFailed("download exceeds the size limit")
                        h.update(chunk)
                        fh.write(chunk)
                    fh.flush()
                    os.fsync(fh.fileno())
                headers = {
                    k: resp.headers[k]
                    for k in ("content-length", "last-modified", "etag", "x-goog-hash")
                    if k in resp.headers
                }
                if "x-goog-hash" in resp.headers:
                    headers["x-goog-hash"] = ",".join(resp.headers.get_list("x-goog-hash"))
                return Download(dest, h.hexdigest(), size, current, headers)
        raise SafeError("too many redirects", code="download_failed")


# ----------------------------------------------------------------------------- extraction


def safe_tar_members(tar: tarfile.TarFile, *, max_total: int) -> Iterator[tarfile.TarInfo]:
    total = 0
    for m in tar:
        name = m.name
        if name.startswith("/") or ".." in Path(name).parts:
            raise ValidationFailed(f"archive member with unsafe path: {name[:80]!r}")
        if m.issym() or m.islnk() or m.isdev() or m.isfifo():
            continue  # links and special files are never extracted
        if m.isfile():
            total += m.size
            if total > max_total:
                raise ValidationFailed("archive expands beyond the size limit")
        yield m


def extract_members(
    archive: Path,
    dest: Path,
    *,
    wanted: tuple[str, ...],
    prefixes: tuple[str, ...],
    max_total: int,
    strip_first: bool = False,
) -> list[str]:
    """Extract only wanted members (exact names) or members under prefixes. Returns relative names."""
    out: list[str] = []
    with tarfile.open(archive, "r:*") as tar:
        for m in safe_tar_members(tar, max_total=max_total):
            name = m.name
            if strip_first:
                parts = Path(name).parts
                if len(parts) < 2:
                    continue
                name = str(Path(*parts[1:]))
            if not m.isfile():
                continue
            if wanted and name not in wanted:
                continue
            if prefixes and not any(name.startswith(p) for p in prefixes):
                continue
            src = tar.extractfile(m)
            if src is None:
                continue
            target = dest / name
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            data = src.read()
            mode = 0o700 if m.mode & 0o111 else 0o600
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), mode)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            out.append(name)
    missing = set(wanted) - set(out)
    if missing:
        raise ValidationFailed(f"archive lacks expected members: {sorted(missing)}")
    return sorted(out)


# ----------------------------------------------------------------------------- installation


def _sha_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _quarantine(root: Path, path: Path, why: str) -> None:
    if not os.path.lexists(path):
        return
    q = root / ".quarantine"
    ensure_private_dir(q)
    os.rename(path, q / f"{path.name}.{why}.{secrets.token_hex(4)}")


def _uv() -> str:
    uv = shutil.which("uv")
    if uv is None:
        raise PrerequisiteMissing("uv is required to install Python-based scanners", code="tool_prerequisite")
    return uv


def install_dir(root: Path, item_id: str, version: str) -> Path:
    return root / item_id / version


def install_tool(layout: Layout, spec: ToolSpec, manifest: ToolManifest) -> dict[str, Any]:
    root = tools_dir(layout)
    ensure_private_dir(root)
    final = install_dir(root, spec.id, spec.version)
    replaced = False
    if final.exists():
        status, _ = discover(layout, spec)
        if status.available or not status.reason.startswith(STALE_INTERPRETER):
            # Healthy, or broken in a way that needs investigation (for example a hash mismatch): never overwritten.
            return {"tool": spec.id, "version": spec.version, "status": "already_installed", "detail": status.reason}
        # The only repair done automatically: a Python tool whose base interpreter changed (1.2.0, R6). The old
        # environment is moved to the quarantine, never deleted, and the tool is installed again from the lock file.
        _quarantine(root, final, "stale-interpreter")
        replaced = True
    ensure_private_dir(root / spec.id)
    staging = root / ".staging" / f"{spec.id}-{secrets.token_hex(6)}"
    ensure_private_dir(root / ".staging")
    ensure_private_dir(staging)
    try:
        receipt: dict[str, Any] = {
            "tool": spec.id,
            "version": spec.version,
            "licence": spec.licence,
            "kind": spec.kind,
            "publisher_integrity": spec.publisher_integrity,
            "installed_at": now_iso(),
            "installed_by": USER_AGENT,
            "manifest_sha256": manifest_sha256(),
        }
        if spec.kind in ("archive", "binary"):
            if not (spec.source_url and spec.expected_sha256 and spec.executable):
                raise ValidationFailed(f"{spec.id}: manifest entry incomplete")
            dl = download(spec.source_url, staging / "download", hosts=manifest.hosts, max_bytes=spec.max_bytes)
            if dl.sha256 != spec.expected_sha256:
                raise ValidationFailed(f"{spec.id} download SHA-256 {dl.sha256} differs from the manifest; refused")
            bindir = staging / "bin"
            bindir.mkdir(mode=0o700)
            if spec.kind == "binary":
                os.rename(dl.path, bindir / spec.executable)
                os.chmod(bindir / spec.executable, 0o700)
            else:
                names = extract_members(
                    dl.path, staging / "x", wanted=spec.archive_members, prefixes=(), max_total=spec.max_bytes * 4
                )
                os.rename(staging / "x" / names[0], bindir / spec.executable)
                shutil.rmtree(staging / "x")
                os.unlink(dl.path)
            exe = bindir / spec.executable
            receipt.update(
                source_url=spec.source_url,
                final_url=dl.final_url,
                download_sha256=dl.sha256,
                download_size=dl.size,
                executable=f"bin/{spec.executable}",
                executable_sha256=_sha_file(exe),
            )
        else:
            if not (spec.requirements and spec.module):
                raise ValidationFailed(f"{spec.id}: manifest entry incomplete")
            req = resources.files("safe_framework.scanners") / "requirements" / spec.requirements
            req_path = staging / "requirements.txt"
            req_path.write_bytes(req.read_bytes())
            venv = staging / "venv"
            env = {"PATH": "/usr/bin:/bin", "HOME": str(staging), "UV_NO_CONFIG": "1", "UV_PYTHON_DOWNLOADS": "never"}
            base_python = os.path.realpath(sys.executable)
            subprocess.run(
                [_uv(), "venv", "--relocatable", "--python", base_python, str(venv)],
                check=True,
                env=env,
                capture_output=True,
                timeout=300,
            )
            subprocess.run(
                [
                    _uv(),
                    "pip",
                    "install",
                    "--python",
                    str(venv / "bin" / "python"),
                    "--require-hashes",
                    "--no-deps",
                    "--only-binary",
                    ":all:",
                    "--no-cache",
                    "--index-url",
                    "https://pypi.org/simple",
                    "-r",
                    str(req_path),
                ],
                check=True,
                env=env,
                capture_output=True,
                timeout=1800,
            )
            receipt.update(
                requirements_sha256=hashlib.sha256(req.read_bytes()).hexdigest(),
                python=base_python,
                module=spec.module,
                executable="venv/bin/python",
            )
        atomic_write_private(staging / "receipt.json", canonical_json(receipt).encode())
        os.rename(staging, final)
        fsync_dir(final.parent)
        status_word = "reinstalled (previous environment quarantined)" if replaced else "installed"
        return {"tool": spec.id, "version": spec.version, "status": status_word, "path": str(final)}
    except BaseException:
        _quarantine(root, staging, "failed")
        raise


def install_data(layout: Layout, spec: DataSpec, manifest: ToolManifest) -> dict[str, Any]:
    root = tools_dir(layout)
    ensure_private_dir(root)
    version = (
        spec.version
        if spec.kind != "osv-db"
        else time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + f"-{secrets.token_hex(3)}"
    )
    final = install_dir(root, spec.id, version)
    if final.exists():
        return {"data": spec.id, "version": version, "status": "already_installed"}
    ensure_private_dir(root / spec.id)
    staging = root / ".staging" / f"{spec.id}-{secrets.token_hex(6)}"
    ensure_private_dir(root / ".staging")
    ensure_private_dir(staging)
    try:
        receipt: dict[str, Any] = {
            "data": spec.id,
            "version": version,
            "licence": spec.licence,
            "publisher_integrity": spec.publisher_integrity,
            "acquired_at": now_iso(),
            "files": {},
        }
        content = staging / "content"
        content.mkdir(mode=0o700)
        if spec.kind == "archive":
            assert spec.source_url  # noqa: S101
            dl = download(spec.source_url, staging / "download.tar.gz", hosts=manifest.hosts, max_bytes=spec.max_bytes)
            if spec.expected_sha256 is not None and dl.sha256 != spec.expected_sha256:
                raise ValidationFailed(f"{spec.id} SHA-256 differs from the manifest; refused")
            names = extract_members(
                dl.path,
                content,
                wanted=(),
                prefixes=spec.archive_prefixes,
                max_total=spec.max_bytes * 4,
                strip_first=True,
            )
            receipt.update(
                source_url=spec.source_url, download_sha256=dl.sha256, download_size=dl.size, member_count=len(names)
            )
            os.unlink(dl.path)
        elif spec.kind == "files":
            for name, url in sorted(spec.files.items()):
                dl = download(url, content / name, hosts=manifest.hosts, max_bytes=spec.max_bytes)
                receipt["files"][name] = {"url": url, "sha256": dl.sha256, "size": dl.size}
        else:
            assert spec.source_url  # noqa: S101
            for eco in spec.ecosystems:
                d = content / "osv-scanner" / eco
                d.mkdir(parents=True, mode=0o700)
                url = f"{spec.source_url}/{eco}/all.zip"
                dl = download(url, d / "all.zip", hosts=manifest.hosts, max_bytes=spec.max_bytes)
                md5_expected = _goog_md5(dl.headers.get("x-goog-hash", ""))
                md5_actual = _b64_md5(dl.path)
                if md5_expected is None or md5_expected != md5_actual:
                    raise ValidationFailed(f"OSV database {eco}: MD5 does not match the storage service's hash")
                receipt["files"][f"osv-scanner/{eco}/all.zip"] = {
                    "url": url,
                    "sha256": dl.sha256,
                    "size": dl.size,
                    "last_modified": dl.headers.get("last-modified", ""),
                    "md5_verified": True,
                }
        receipt["content_sha256"] = (
            hashlib.sha256(canonical_json(receipt["files"]).encode()).hexdigest()
            if receipt["files"]
            else receipt.get("download_sha256")
        )
        atomic_write_private(staging / "receipt.json", canonical_json(receipt).encode())
        os.rename(staging, final)
        fsync_dir(final.parent)
        return {"data": spec.id, "version": version, "status": "installed", "path": str(final)}
    except BaseException:
        _quarantine(root, staging, "failed")
        raise


def _goog_md5(header: str) -> str | None:
    for raw in header.split(","):
        part = raw.strip()
        if part.startswith("md5="):
            return part[4:]
    return None


def _b64_md5(path: Path) -> str:
    import base64

    h = hashlib.md5(usedforsecurity=False)
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return base64.b64encode(h.digest()).decode()


# ----------------------------------------------------------------------------- discovery


@dataclass(frozen=True)
class InstalledTool:
    spec: ToolSpec
    root: Path
    receipt: dict[str, Any]

    @property
    def executable(self) -> Path:
        return self.root / str(self.receipt["executable"])

    def argv(self) -> list[str]:
        if self.spec.kind == "python":
            if self.spec.entry:
                mod, fn = self.spec.entry.split(":")
                code = f"import sys; from {mod} import {fn} as m; sys.argv[0] = {self.spec.id!r}; sys.exit(m())"
                return [str(self.executable), "-I", "-B", "-c", code]
            return [str(self.executable), "-I", "-B", "-m", str(self.spec.module)]
        return [str(self.executable)]


@dataclass(frozen=True)
class ToolStatus:
    tool_id: str
    version: str
    available: bool
    reason: str
    path: str | None = None
    executable_sha256: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


def _read_receipt(path: Path) -> dict[str, Any]:
    data = json.loads((path / "receipt.json").read_bytes())
    if not isinstance(data, dict):
        raise ValueError("receipt is not an object")
    return data


def discover(layout: Layout, spec: ToolSpec) -> tuple[ToolStatus, InstalledTool | None]:
    root = install_dir(tools_dir(layout), spec.id, spec.version)
    if not root.is_dir():
        return ToolStatus(spec.id, spec.version, False, "not installed (`safe tools install`)"), None
    try:
        receipt = _read_receipt(root)
    except (OSError, ValueError):
        return ToolStatus(spec.id, spec.version, False, "installation receipt missing or unreadable"), None
    tool = InstalledTool(spec, root, receipt)
    exe = tool.executable
    if exe.is_symlink() and spec.kind != "python":
        return ToolStatus(spec.id, spec.version, False, "executable is a symbolic link"), None
    if not exe.exists():
        return ToolStatus(spec.id, spec.version, False, "executable missing"), None
    if spec.kind != "python":
        actual = _sha_file(exe)
        if actual != receipt.get("executable_sha256"):
            return ToolStatus(spec.id, spec.version, False, "executable hash differs from the receipt; refusing"), None
    else:
        real = os.path.realpath(exe)
        recorded = receipt.get("python")
        if recorded and real != recorded:
            # The venv's base interpreter changed after installation (for example a Homebrew Python patch upgrade).
            # The scanner sandbox allows only the recorded interpreter, so the tool cannot run: never report it as
            # verified (1.2.0, R6 bounded failures).
            return (
                ToolStatus(
                    spec.id,
                    spec.version,
                    False,
                    f"{STALE_INTERPRETER} (was "
                    f"{_short_python(str(recorded))}, now {_short_python(real)}); reinstall: "
                    f"`safe tools install {spec.id}`",
                ),
                None,
            )
        actual = _sha_file(Path(real))
        req = resources.files("safe_framework.scanners") / "requirements" / str(spec.requirements)
        if hashlib.sha256(req.read_bytes()).hexdigest() != receipt.get("requirements_sha256"):
            return ToolStatus(spec.id, spec.version, False, "installed environment does not match the lock file"), None
    return ToolStatus(spec.id, spec.version, True, "installed and verified", str(root), actual), tool


#: Reason prefix for a Python tool whose venv base interpreter changed after installation.
STALE_INTERPRETER = "base Python interpreter changed since installation"


def _short_python(path: str) -> str:
    """A version-bearing tail of an interpreter path (no user paths in messages)."""
    parts = Path(path).parts
    for i, part in enumerate(parts):
        if part.startswith("python@") or part == "Python.framework":
            return "/".join(parts[i : i + 2])
    return Path(path).name


def data_snapshot(layout: Layout, spec: DataSpec) -> tuple[Path, dict[str, Any]] | None:
    """The installed data item (newest snapshot for osv-db), or None."""
    base = tools_dir(layout) / spec.id
    if not base.is_dir():
        return None
    versions = sorted(p for p in base.iterdir() if p.is_dir() and not p.name.startswith("."))
    if spec.kind != "osv-db":
        versions = [p for p in versions if p.name == spec.version]
    if not versions:
        return None
    root = versions[-1]
    try:
        return root, _read_receipt(root)
    except (OSError, ValueError):
        return None


def inventory(layout: Layout) -> dict[str, Any]:
    m = load_manifest()
    tools = []
    for spec in m.tools:
        st, _ = discover(layout, spec)
        tools.append(
            {
                **st.as_dict(),
                "title": spec.title,
                "licence": spec.licence,
                "network": spec.network,
                "disciplines": list(spec.disciplines),
                "publisher_integrity": spec.publisher_integrity,
            }
        )
    data = []
    for d in m.data:
        snap = data_snapshot(layout, d)
        data.append(
            {
                "data_id": d.id,
                "version": snap[1].get("version") if snap else d.version,
                "available": snap is not None,
                "licence": d.licence,
                "content_sha256": snap[1].get("content_sha256") if snap else None,
                "acquired_at": snap[1].get("acquired_at") if snap else None,
            }
        )
    return {"tools_dir": str(tools_dir(layout)), "manifest_sha256": manifest_sha256(), "tools": tools, "data": data}


def receipt_bytes(path: Path) -> bytes:
    return io.BytesIO((path / "receipt.json").read_bytes()).getvalue()
