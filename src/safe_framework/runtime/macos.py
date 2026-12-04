"""Native macOS runtime preflight (AC-M5-06, AC-M5-17) and VM feasibility (read-only checks only).

Native testing needs:

* the Accessibility and Screen Recording permissions;
* an unlocked GUI session;
* for exploit validation, a disposable macOS VM (I3).

SAFE only *reads* these facts: it never prompts, never edits TCC databases and never changes
security settings. A missing permission or a locked session yields a ``WAITING`` decision with the
reason; it is not a failure. The checks use public preflight APIs that do not prompt
(``AXIsProcessTrusted``, ``CGPreflightScreenCaptureAccess``, ``CGSessionCopyCurrentDictionary``).
"""

from __future__ import annotations

import ctypes
import ctypes.util
import platform
import shutil
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from safe_framework.fsutil import free_bytes

#: Planning figures for a disposable macOS VM (I3), recorded for the owner decision. Not downloaded.
VM_REQUIREMENTS = {
    "restore_image_bytes": 18 * 1024**3,  # an IPSW is typically 15–18 GiB
    "vm_disk_bytes": 80 * 1024**3,
    "memory_bytes": 8 * 1024**3,
    "note": "Apple's licence allows at most two concurrent macOS VMs per Mac; APFS clones keep per-run cost low",
}


@dataclass(frozen=True)
class NativeFacts:
    is_macos: bool
    accessibility: bool | None
    screen_recording: bool | None
    session_locked: bool | None
    on_console: bool | None


def _cf_bool(d: Any, key: str) -> bool | None:  # pragma: no cover - thin ctypes glue
    cf = ctypes.CDLL(ctypes.util.find_library("CoreFoundation") or "")
    cf.CFStringCreateWithCString.restype = ctypes.c_void_p
    cf.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]
    cf.CFDictionaryGetValue.restype = ctypes.c_void_p
    cf.CFDictionaryGetValue.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    cf.CFBooleanGetValue.restype = ctypes.c_bool
    cf.CFBooleanGetValue.argtypes = [ctypes.c_void_p]
    k = cf.CFStringCreateWithCString(None, key.encode(), 0x08000100)
    v = cf.CFDictionaryGetValue(d, k)
    return None if not v else bool(cf.CFBooleanGetValue(v))


def probe_native() -> NativeFacts:  # pragma: no cover - depends on the host session
    if platform.system() != "Darwin":
        return NativeFacts(False, None, None, None, None)
    acc = scr = locked = console = None
    try:
        ax = ctypes.CDLL("/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices")
        ax.AXIsProcessTrusted.restype = ctypes.c_bool
        acc = bool(ax.AXIsProcessTrusted())
        cg = ctypes.CDLL("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics")
        cg.CGPreflightScreenCaptureAccess.restype = ctypes.c_bool
        scr = bool(cg.CGPreflightScreenCaptureAccess())
        cg.CGSessionCopyCurrentDictionary.restype = ctypes.c_void_p
        d = cg.CGSessionCopyCurrentDictionary()
        if d:
            locked = bool(_cf_bool(d, "CGSSessionScreenIsLocked"))
            console = _cf_bool(d, "kCGSSessionOnConsoleKey")
    except OSError:
        pass
    return NativeFacts(True, acc, scr, locked, console)


def native_preflight(facts: NativeFacts) -> dict[str, Any]:
    """Decision for native GUI testing: ready, or WAITING with the exact reason (never a silent prompt)."""
    if not facts.is_macos:
        return {"state": "UNAVAILABLE", "reasons": ["not macOS"]}
    reasons = []
    if facts.accessibility is not True:
        reasons.append(
            "Accessibility permission not granted (System Settings › Privacy & Security › Device Control and Data "
            "Access; called Accessibility before macOS 27)"
        )
    if facts.screen_recording is not True:
        reasons.append(
            "Screen Recording permission not granted (System Settings › Privacy & Security › Screen & System Audio "
            "Recording)"
        )
    if facts.session_locked:
        reasons.append("GUI session is locked")
    if facts.on_console is False:
        reasons.append("session is not on the console")
    return {"state": "WAITING" if reasons else "READY", "reasons": reasons}


TART_VERSION = "2.42.0"


def vm_feasibility(
    *,
    evidence_dir: str,
    which: Callable[[str], str | None] = shutil.which,
    vm_root: Path | None = None,
    tools_root: Path | None = None,
) -> dict[str, Any]:
    """Read-only assessment of disposable macOS VM (I3) support on this host.

    M8: with SAFE's own Tart installation (``tools_root``) and VM storage (``vm_root``), the VM is available only
    after the golden image has been provisioned **and** verified isolated (``golden-verified.json``)."""
    if vm_root is not None and tools_root is not None:
        tart = tools_root / "tart" / TART_VERSION / "tart.app" / "Contents" / "MacOS" / "tart"
        marker = vm_root / "state" / "macos-vm" / "golden-verified.json"
        golden = (vm_root / "tart-home" / "vms" / "safe-golden").is_dir()
        blockers = [
            msg
            for ok, msg in (
                (tart.is_file(), f"Tart {TART_VERSION} is not installed in SAFE's tools directory"),
                (golden, "golden macOS image missing"),
                (marker.is_file(), "golden image not yet provisioned and verified isolated (owner step)"),
            )
            if not ok
        ]
        if tart.is_file():
            return {
                "backend": "tart",
                "tart": str(tart),
                "golden_present": golden,
                "golden_verified": marker.is_file(),
                "available": not blockers,
                "blockers": blockers,
                "isolation": "I3 (disposable clone, null network, no shared devices) when available",
                "consequence": "native exploit validation still requires I3 and a per-action owner approval",
            }
    try:
        out = subprocess.run(
            ["/usr/sbin/sysctl", "-n", "kern.hv_support"], capture_output=True, timeout=10, check=False
        )
        hv = out.stdout.decode().strip() == "1"
    except (OSError, subprocess.TimeoutExpired):
        hv = False
    tools = {t: which(t) for t in ("tart", "vfkit", "limactl", "utmctl", "prlctl", "vmrun")}
    free = free_bytes(Path(evidence_dir))
    need = VM_REQUIREMENTS["restore_image_bytes"] + VM_REQUIREMENTS["vm_disk_bytes"]  # type: ignore[operator]
    blockers = []
    if not hv:
        blockers.append("hardware virtualization not available")
    if not any(tools.values()):
        blockers.append("no VM tool installed (installing one requires owner authorization)")
    blockers.append(
        "no macOS restore image or golden VM image present; downloading one (~15–18 GiB) requires owner authorization"
    )
    if free < need:
        blockers.append(f"insufficient free space ({free // 1024**3} GiB < {need // 1024**3} GiB)")
    return {
        "virtualization_framework": hv,
        "tools": tools,
        "free_bytes": free,
        "required_bytes": need,
        "requirements": VM_REQUIREMENTS,
        "available": False,
        "blockers": blockers,
        "consequence": "native macOS execution and exploit validation stay disabled (I3 required)",
    }
