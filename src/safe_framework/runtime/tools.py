"""SAFE-managed runtime tool images: a headless browser and OWASP ZAP (owner-authorized in M6).

Both run **only inside a target environment's internal network** (no route out) and are driven by
SAFE through narrow adapters (:mod:`safe_framework.dynamic.browser`, :mod:`safe_framework.dynamic.zap`).

Integrity:

* the base is the digest-pinned runtime image;
* Alpine packages are pinned to exact versions and their signatures are verified by ``apk``;
* the ZAP release archive is checked against the publisher SHA-256 recorded on its GitHub release
  before it is unpacked; unpacking skips links and refuses path escapes.

A receipt records the resulting image id, the installed package versions and the measured size.
At run time SAFE uses the image only when its id matches the receipt, and never pulls. Builds that
fetch packages are the only SAFE builds with network access; they run only during the explicit
owner-authorized installation.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import stat
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from safe_framework.errors import IntegrityViolation, PrerequisiteMissing, ValidationFailed
from safe_framework.fsutil import atomic_write_private, ensure_private_dir, make_owned_tempdir, remove_owned_tree
from safe_framework.paths import Layout
from safe_framework.runtime.docker import Docker
from safe_framework.runtime.images import BASE_IMAGE_REF
from safe_framework.scanners.toolchain import download, tools_dir

TOOL_LABEL = "safe.tool"
GITHUB_HOSTS = ("github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com")


@dataclass(frozen=True)
class RuntimeTool:
    id: str
    title: str
    version: str
    licence: str
    publisher: str
    apk: tuple[str, ...]
    archive_url: str | None = None
    archive_sha256: str | None = None
    archive_bytes: int | None = None
    archive_root: str | None = None
    run_user: str = "101:101"


BROWSER = RuntimeTool(
    "safe-browser",
    "Chromium headless shell (Alpine package)",
    "158.0.8127.36-r0",
    "BSD-3-Clause (Chromium) and component licences of the Alpine packages",
    "Alpine Linux v3.24 community repository (signed APKs)",
    ("chromium-headless-shell=158.0.8127.36-r0",),
)
ZAP = RuntimeTool(
    "safe-zap",
    "OWASP ZAP (cross-platform release) on OpenJDK 21 JRE",
    "2.17.0",
    "Apache-2.0 (ZAP); GPL-2.0 with Classpath Exception (OpenJDK)",
    "ZAP project GitHub release (publisher SHA-256) + Alpine v3.24 (signed APKs)",
    ("openjdk21-jre-headless=21.0.13.1_p2-r0",),
    archive_url="https://github.com/zaproxy/zaproxy/releases/download/v2.17.0/ZAP_2.17.0_Crossplatform.zip",
    archive_sha256="94c8f767b1c2e94f0db66b3ae56514d5e3f5a728ee1b6c798e0c8fe2d61fbff0",
    archive_bytes=286_652_857,
    archive_root="ZAP_2.17.0",
)
TOOLS: dict[str, RuntimeTool] = {t.id: t for t in (BROWSER, ZAP)}
MAX_UNPACKED = 700 * 1024 * 1024


def receipt_path(layout: Layout, tool_id: str) -> Path:
    return tools_dir(layout) / "runtime" / f"{tool_id}.json"


def _dockerfile(tool: RuntimeTool) -> str:
    lines = [
        f"FROM {BASE_IMAGE_REF}",
        "USER root",
        f"RUN apk add --no-cache {' '.join(tool.apk)} && apk info -v > /etc/safe-tool-packages",
    ]
    if tool.archive_root:
        lines += [f"COPY {tool.archive_root} /opt/zap"]  # modes normalised while unpacking (no duplicate layer)
    lines += ["USER 101", "ENTRYPOINT []"]
    return "\n".join(lines) + "\n"


def _unzip(archive: Path, dest: Path, root: str) -> int:
    total = 0
    with zipfile.ZipFile(archive) as z:
        for info in z.infolist():
            name = info.filename
            if name.startswith("/") or ".." in Path(name).parts or not name.startswith(root + "/"):
                raise ValidationFailed(f"unsafe or unexpected archive member: {name[:120]}")
            mode = (info.external_attr >> 16) & 0o177777
            if stat.S_ISLNK(mode):
                continue
            total += info.file_size
            if total > MAX_UNPACKED:
                raise ValidationFailed("archive expands beyond the size limit")
            target = dest / name
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with z.open(info) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)
            target.chmod(0o755 if mode & 0o111 else 0o644)
    for d in [dest, *[p for p in dest.rglob("*") if p.is_dir()]]:
        d.chmod(0o755)  # readable by the image's unprivileged user
    return total


def install(layout: Layout, docker: Docker, tool_id: str) -> dict[str, Any]:
    tool = TOOLS[tool_id]
    root = tools_dir(layout) / "runtime"
    ensure_private_dir(root)
    current = status_one(layout, docker, tool)
    if current["available"]:
        return {**current, "status": "already_installed"}
    tmp = make_owned_tempdir(root, f"build-{tool.id}-")
    started = time.monotonic()
    try:
        archive_info: dict[str, Any] = {}
        if tool.archive_url:
            dl = download(
                tool.archive_url,
                tmp / "archive.zip",
                hosts=GITHUB_HOSTS,
                max_bytes=int((tool.archive_bytes or 0) * 1.05) + 1,
            )
            if dl.sha256 != tool.archive_sha256:
                raise IntegrityViolation(
                    f"{tool.id}: archive SHA-256 differs from the publisher's ({dl.sha256} != {tool.archive_sha256})"
                )
            unpacked = _unzip(tmp / "archive.zip", tmp / "ctx", tool.archive_root or "")
            (tmp / "archive.zip").unlink()
            archive_info = {
                "url": tool.archive_url,
                "sha256": dl.sha256,
                "bytes": dl.size,
                "unpacked_bytes": unpacked,
                "verified": "publisher SHA-256 (GitHub release asset digest)",
            }
        (tmp / "ctx").mkdir(exist_ok=True)
        (tmp / "ctx" / "Dockerfile").write_text(_dockerfile(tool))
        tag = f"safe-tool/{tool.id}:{tool.version.replace('+', '-')}"
        r = docker.run(
            [
                "build",
                "--quiet",
                "--pull=false",
                "--label",
                f"{TOOL_LABEL}={tool.id}",
                "--label",
                f"safe.tool.version={tool.version}",
                "--tag",
                tag,
                str(tmp / "ctx"),
            ],
            timeout=1800,
        )
        image_id = r.stdout.strip().splitlines()[-1]
        pk = docker.run(
            [
                "run",
                "--rm",
                "--pull",
                "never",
                "--network",
                "none",
                "--entrypoint",
                "cat",
                image_id,
                "/etc/safe-tool-packages",
            ],
            timeout=60,
        ).stdout.split()
        data = docker.inspect(image_id, kind="image") or {}
        receipt = {
            "tool": tool.id,
            "title": tool.title,
            "version": tool.version,
            "image_id": image_id,
            "tag": tag,
            "base": BASE_IMAGE_REF,
            "apk_pins": list(tool.apk),
            "packages": sorted(pk)[:400],
            "image_bytes": data.get("Size"),
            "archive": archive_info,
            "licence": tool.licence,
            "publisher": tool.publisher,
            "built_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "build_seconds": round(time.monotonic() - started, 1),
        }
        atomic_write_private(receipt_path(layout, tool.id), json.dumps(receipt, indent=1, sort_keys=True).encode())
        return {**status_one(layout, docker, tool), "status": "installed"}
    finally:
        remove_owned_tree(tmp, allowed_parent=root)


def status_one(layout: Layout, docker: Docker, tool: RuntimeTool) -> dict[str, Any]:
    p = receipt_path(layout, tool.id)
    base = {
        "tool": tool.id,
        "title": tool.title,
        "version": tool.version,
        "licence": tool.licence,
        "publisher": tool.publisher,
    }
    if not p.exists():
        return {**base, "available": False, "reason": "not installed (safe runtime tools install)"}
    rec = json.loads(p.read_text())
    data = docker.inspect(rec["image_id"], kind="image")
    labels = ((data or {}).get("Config") or {}).get("Labels") or {}
    if data is None or labels.get(TOOL_LABEL) != tool.id:
        return {**base, "available": False, "reason": "receipt present but the image is missing or not SAFE's"}
    return {
        **base,
        "available": True,
        "image_id": rec["image_id"],
        "image_bytes": data.get("Size"),
        "packages_sha256": hashlib.sha256("\n".join(rec.get("packages", [])).encode()).hexdigest(),
        "archive": rec.get("archive"),
        "reason": "installed and verified (image id matches receipt)",
    }


def remove(layout: Layout, docker: Docker, tool_id: str) -> dict[str, Any]:
    """Remove a SAFE tool image (label-verified) and its receipt."""
    p = receipt_path(layout, tool_id)
    removed = []
    for img in docker.ids_with_label("image", f"{TOOL_LABEL}={tool_id}"):
        docker.run(["image", "rm", "--force", img], check=False, timeout=120)
        removed.append(img)
    if p.exists():
        p.unlink()
    return {"tool": tool_id, "removed_images": removed}


def status(layout: Layout, docker: Docker) -> list[dict[str, Any]]:
    return [status_one(layout, docker, t) for t in TOOLS.values()]


def image_for(layout: Layout, docker: Docker, tool_id: str) -> str:
    st = status_one(layout, docker, TOOLS[tool_id])
    if not st["available"]:
        raise PrerequisiteMissing(f"{tool_id}: {st['reason']}", code="tool_unavailable")
    return str(st["image_id"])
