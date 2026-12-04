"""OS-package and container-image inventory for vulnerability matching (M8, TOOL-05).

SAFE reads distribution package databases itself (no extra tool, no Docker): APK (``lib/apk/db/installed``) and
dpkg (``var/lib/dpkg/status`` and ``status.d/``), plus ``os-release``, either from a directory tree or from the
layers of an OCI image layout (applied in order, honouring ``.wh.`` whiteouts and opaque directories). The
result is a CycloneDX SBOM keyed by **source package** (distribution advisories are indexed by source
package), matched offline by the pinned OSV-Scanner against SAFE's OSV distribution databases.

It also derives image runtime-configuration checks from the OCI image config (user, secret-like environment
variables, exposed privileged ports, healthcheck).

Untrusted input: every read is size-bounded, archive members are never extracted to disk, links are ignored,
and anything unsupported (RPM databases, unreadable layers, unknown distributions) is reported, never silently
treated as clean.
"""

from __future__ import annotations

import gzip
import io
import json
import re
import tarfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

APK_DB = "lib/apk/db/installed"
DPKG_DB = "var/lib/dpkg/status"
DPKG_DIR = "var/lib/dpkg/status.d/"
RPM_DBS = ("var/lib/rpm/Packages", "var/lib/rpm/rpmdb.sqlite", "usr/lib/sysimage/rpm/rpmdb.sqlite")
OS_RELEASE = ("etc/os-release", "usr/lib/os-release")
MAX_FILE = 32 * 1024 * 1024
MAX_LAYERS = 256
MAX_LAYER_BYTES = 4 * 1024 * 1024 * 1024
SUPPORTED_DISTROS = {"alpine": "apk", "debian": "deb", "ubuntu": "deb"}
SECRET_ENV = re.compile(r"(?i)(secret|token|passw(or)?d|api[_-]?key|private[_-]?key|credential)")


@dataclass
class Package:
    kind: str  # apk | deb
    name: str  # binary package
    version: str
    source: str  # source/origin package (advisories are keyed by it)
    arch: str = ""


@dataclass
class Inventory:
    origin: str  # "tree" | "oci-image"
    distro_id: str | None = None
    distro_version: str | None = None
    packages: list[Package] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    unsupported: list[str] = field(default_factory=list)
    image_config: dict[str, Any] | None = None

    @property
    def supported(self) -> bool:
        return bool(self.packages) and self.distro_id in SUPPORTED_DISTROS


def parse_os_release(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        k, sep, v = line.partition("=")
        if sep and re.fullmatch(r"[A-Z_]{1,40}", k.strip()):
            out[k.strip()] = v.strip().strip('"').strip("'")[:200]
    return out


def parse_apk(text: str) -> list[Package]:
    pkgs: list[Package] = []
    for stanza in text.split("\n\n"):
        f: dict[str, str] = {}
        for line in stanza.splitlines():
            if len(line) > 2 and line[1] == ":":
                f.setdefault(line[0], line[2:].strip()[:200])
        if f.get("P") and f.get("V"):
            pkgs.append(Package("apk", f["P"], f["V"], f.get("o") or f["P"], f.get("A", "")))
    return pkgs


def parse_dpkg(text: str) -> list[Package]:
    pkgs: list[Package] = []
    for stanza in re.split(r"\n\s*\n", text):
        f: dict[str, str] = {}
        for line in stanza.splitlines():
            if line[:1].isspace():
                continue
            k, sep, v = line.partition(":")
            if sep:
                f.setdefault(k.strip(), v.strip()[:300])
        status = f.get("Status", "install ok installed")
        if not f.get("Package") or not f.get("Version") or "installed" not in status.split()[-1:]:
            continue
        src = f.get("Source", f["Package"])
        m = re.fullmatch(r"(\S+)\s*\((\S+)\)", src)
        src_name, src_ver = (m.group(1), m.group(2)) if m else (src.split()[0], f["Version"])
        pkgs.append(Package("deb", f["Package"], src_ver if m else f["Version"], src_name, f.get("Architecture", "")))
    return pkgs


def _read(path: Path) -> str | None:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_FILE:
        return None
    return path.read_bytes().decode("utf-8", "replace")


def _apply(files: dict[str, str], inv: Inventory) -> None:
    rel = next((files[p] for p in OS_RELEASE if p in files), None)
    if rel is not None:
        osr = parse_os_release(rel)
        inv.distro_id = (osr.get("ID") or "").lower() or None
        inv.distro_version = osr.get("VERSION_ID")
    if APK_DB in files:
        inv.packages += parse_apk(files[APK_DB])
    if DPKG_DB in files:
        inv.packages += parse_dpkg(files[DPKG_DB])
    for p, text in sorted(files.items()):
        if p.startswith(DPKG_DIR):
            inv.packages += parse_dpkg(text)
    for p in RPM_DBS:
        if p in files:
            inv.unsupported.append(f"RPM package database ({p}): RPM matching is not supported; NOT TESTED")
    if inv.packages and inv.distro_id not in SUPPORTED_DISTROS:
        inv.unsupported.append(f"distribution {inv.distro_id or 'unknown'!r} is not supported; NOT TESTED")


def from_tree(root: Path) -> Inventory:
    inv = Inventory("tree")
    files: dict[str, str] = {}
    for rel in (*OS_RELEASE, APK_DB, DPKG_DB):
        text = _read(root / rel)
        if text is not None:
            files[rel] = text
    d = root / DPKG_DIR
    if d.is_dir() and not d.is_symlink():
        for f in sorted(d.iterdir())[:2000]:
            text = _read(f)
            if text is not None:
                files[DPKG_DIR + f.name] = text
    for rel in RPM_DBS:
        if (root / rel).is_file():
            files[rel] = ""
    _apply(files, inv)
    return inv


def _blob(layout: Path, digest: str, limit: int) -> bytes:
    algo, _, hexd = digest.partition(":")
    if algo != "sha256" or not re.fullmatch(r"[0-9a-f]{64}", hexd):
        raise ValueError("unsupported or malformed digest")
    p = layout / "blobs" / "sha256" / hexd
    if p.is_symlink() or not p.is_file() or p.stat().st_size > limit:
        raise ValueError("blob missing, linked or too large")
    return p.read_bytes()


def is_oci_layout(root: Path) -> bool:
    return (root / "oci-layout").is_file() and (root / "index.json").is_file()


def from_oci_layout(root: Path) -> Inventory:
    inv = Inventory("oci-image")
    try:
        index = json.loads(_blob_or_file(root / "index.json"))
        mdesc = (index.get("manifests") or [None])[0]
        manifest = json.loads(_blob(root, str(mdesc["digest"]), MAX_FILE))
        if manifest.get("manifests"):  # image index → first platform manifest
            manifest = json.loads(_blob(root, str(manifest["manifests"][0]["digest"]), MAX_FILE))
        config = json.loads(_blob(root, str(manifest["config"]["digest"]), MAX_FILE))
        layers = list(manifest.get("layers") or [])
    except (ValueError, KeyError, TypeError, IndexError, OSError) as exc:
        inv.notes.append(f"OCI layout unreadable: {exc.__class__.__name__}")
        return inv
    inv.image_config = config.get("config") or {}
    files: dict[str, str] = {}
    wanted = (*OS_RELEASE, APK_DB, DPKG_DB, *RPM_DBS)
    for n, layer in enumerate(layers[:MAX_LAYERS]):
        try:
            data = _blob(root, str(layer["digest"]), MAX_LAYER_BYTES)
            _apply_layer(data, files, wanted)
        except (ValueError, KeyError, OSError, tarfile.TarError, EOFError) as exc:
            inv.notes.append(f"layer {n} unreadable ({exc.__class__.__name__}): later results may be incomplete")
    if len(layers) > MAX_LAYERS:
        inv.notes.append(f"only the first {MAX_LAYERS} layers were read")
    _apply(files, inv)
    return inv


def _blob_or_file(p: Path) -> bytes:
    if p.is_symlink() or not p.is_file() or p.stat().st_size > MAX_FILE:
        raise ValueError("index.json missing or too large")
    return p.read_bytes()


def _apply_layer(data: bytes, files: dict[str, str], wanted: tuple[str, ...]) -> None:
    raw = gzip.decompress(data) if data[:2] == b"\x1f\x8b" else data
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tar:
        for m in tar:
            name = m.name.lstrip("./").lstrip("/")
            base = name.rsplit("/", 1)[-1]
            parent = name.rsplit("/", 1)[0] + "/" if "/" in name else ""
            if base == ".wh..wh..opq":
                for k in [k for k in files if k.startswith(parent)]:
                    del files[k]
                continue
            if base.startswith(".wh."):
                target = parent + base[4:]
                for k in [k for k in files if k == target or k.startswith(target + "/")]:
                    del files[k]
                continue
            if not m.isfile() or m.size > MAX_FILE:
                continue
            if name in wanted or name.startswith(DPKG_DIR):
                f = tar.extractfile(m)
                if f is not None:
                    files[name] = f.read().decode("utf-8", "replace") if name not in RPM_DBS else ""


def collect(snapshot: Path) -> Inventory:
    return from_oci_layout(snapshot) if is_oci_layout(snapshot) else from_tree(snapshot)


def present(snapshot: Path) -> bool:
    """Cheap applicability test (no parsing)."""
    if is_oci_layout(snapshot):
        return True
    return any((snapshot / p).is_file() for p in (APK_DB, DPKG_DB, *RPM_DBS)) or (snapshot / DPKG_DIR).is_dir()


def purl(inv: Inventory, p: Package) -> str:
    distro = inv.distro_id or "unknown"
    q = f"?distro={distro}-{inv.distro_version}" if inv.distro_version else ""
    return f"pkg:{p.kind}/{distro}/{p.source}@{p.version}{q}"


def cyclonedx(inv: Inventory) -> dict[str, Any]:
    """Source packages, deduplicated, as CycloneDX 1.5 components (binary package names kept as properties)."""
    comps: dict[str, dict[str, Any]] = {}
    for p in inv.packages:
        u = purl(inv, p)
        c = comps.setdefault(
            u,
            {"type": "library", "name": p.source, "version": p.version, "purl": u, "properties": []},
        )
        c["properties"].append({"name": "safe:binary-package", "value": p.name})
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "operating-system",
                "name": inv.distro_id or "unknown",
                "version": inv.distro_version or "",
            }
        },
        "components": [comps[k] for k in sorted(comps)],
    }


def image_checks(config: dict[str, Any] | None) -> list[dict[str, str]]:
    """Runtime-configuration checks from an OCI image config. Each item: check, outcome, detail, severity."""
    if config is None:
        return []
    out: list[dict[str, str]] = []
    user = str(config.get("User") or "").strip()
    if user in ("", "0", "root", "0:0", "root:root"):
        out.append(
            {
                "check": "image.non-root-user",
                "outcome": "fail",
                "severity": "medium",
                "detail": "the image runs as root (no non-root USER set)",
            }
        )
    else:
        out.append(
            {
                "check": "image.non-root-user",
                "outcome": "pass",
                "severity": "info",
                "detail": "image sets a non-root USER",
            }
        )
    for env in config.get("Env") or []:
        name, sep, value = str(env).partition("=")
        if sep and value and SECRET_ENV.search(name):
            out.append(
                {
                    "check": "image.no-secrets-in-env",
                    "outcome": "fail",
                    "severity": "high",
                    "detail": f"environment variable {name[:60]} looks like a baked-in secret",
                }
            )
    for port in config.get("ExposedPorts") or {}:
        num = re.match(r"(\d+)", str(port))
        if num and int(num.group(1)) < 1024:
            out.append(
                {
                    "check": "image.unprivileged-ports",
                    "outcome": "observation",
                    "severity": "low",
                    "detail": f"exposes privileged port {port}",
                }
            )
    if not config.get("Healthcheck"):
        out.append(
            {
                "check": "image.healthcheck",
                "outcome": "observation",
                "severity": "info",
                "detail": "no HEALTHCHECK defined (availability, not a vulnerability)",
            }
        )
    return out
