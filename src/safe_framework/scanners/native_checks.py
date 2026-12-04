"""SAFE native checks: macOS Info.plist, launchd jobs, shell scripts and code signatures.

Runs as a standalone, standard-library-only script inside the scanner sandbox::

    python -I native_checks.py ROOT MODE OUT.jsonl      (MODE: source | artifact)

It reads target files (never executes them), parses property lists with ``plistlib`` (size-capped),
and for ``artifact`` mode asks ``/usr/bin/codesign`` (the only program it may execute) about each
Mach-O executable. It writes one JSON object per line::

    {"check": ID, "path": REL, "outcome": "pass"|"fail"|"observation", "detail": TEXT, "data": {...}}

"pass" records only what was directly observed for that file (a fact), never a whole control.
"""

from __future__ import annotations

import json
import os
import plistlib
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

MAX_FILE = 5 * 1024 * 1024
MAX_FILES = 50_000
SHARED_TMP = ("/tmp/", "/var/tmp/", "/private/tmp/", "/private/var/tmp/", "/Users/Shared/")  # noqa: S108 - paths flagged in target configs
RUNTIME_EXCEPTIONS = (
    "com.apple.security.cs.allow-jit",
    "com.apple.security.cs.allow-unsigned-executable-memory",
    "com.apple.security.cs.allow-dyld-environment-variables",
    "com.apple.security.cs.disable-library-validation",
    "com.apple.security.cs.disable-executable-page-protection",
)
DEBUG_ENTITLEMENTS = ("com.apple.security.get-task-allow",)
SHELLS = ("sh", "bash", "zsh", "dash", "ksh")
CODESIGN = "/usr/bin/codesign"
MACHO_MAGIC = {b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xfe\xed\xfa\xcf"}
LABEL_RE = re.compile(r"^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+){2,}$")
PLACEHOLDER_RE = re.compile(r"^\s*(todo|tbd|fixme|placeholder|lorem|xxx|test)?\s*$", re.I)

_out: Any = None


def emit(check: str, rel: str, outcome: str, detail: str, **data: Any) -> None:
    _out.write(
        json.dumps({"check": check, "path": rel, "outcome": outcome, "detail": detail, "data": data}, sort_keys=True)
        + "\n"
    )


def files(root: Path) -> list[Path]:
    out: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in (".git",))
        for f in sorted(filenames):
            p = Path(dirpath) / f
            if p.is_symlink() or not p.is_file():
                continue
            out.append(p)
            if len(out) >= MAX_FILES:
                return out
    return out


def read(p: Path) -> bytes | None:
    try:
        if p.stat().st_size > MAX_FILE:
            return None
        return p.read_bytes()
    except OSError:
        return None


def load_plist(data: bytes) -> Any:
    try:
        return plistlib.loads(data)
    except Exception:  # noqa: BLE001 - malformed target content is reported, never fatal
        return None


# ------------------------------------------------------------------------------------- shell


def shell_interpreter(data: bytes, name: str) -> str | None:
    first = data.split(b"\n", 1)[0].decode("utf-8", "replace")
    if first.startswith("#!"):
        parts = first[2:].strip().split()
        if parts:
            prog = os.path.basename(parts[0])
            if prog == "env" and len(parts) > 1:
                prog = parts[1]
            if prog in SHELLS:
                return prog
        return None
    if name.endswith((".sh", ".bash", ".zsh", ".ksh")):
        return ""
    return None


def check_shell(rel: str, data: bytes, interp: str) -> None:
    text = data.decode("utf-8", "replace")
    lines = text.splitlines()
    if not interp:
        emit("safe.shell.strict_mode", rel, "fail", "no interpreter line (#!)")
    strict = re.search(r"^\s*set\s+-[a-zA-Z]*e[a-zA-Z]*(\s+-o\s+pipefail|[a-zA-Z]*o\s+pipefail)?", text, re.M)
    has_u = re.search(r"^\s*set\s+-[a-zA-Z]*u", text, re.M)
    has_pipefail = "pipefail" in text
    if strict and has_u and has_pipefail:
        emit("safe.shell.strict_mode", rel, "pass", "errexit, nounset and pipefail set")
    else:
        missing = [n for n, ok in (("errexit", strict), ("nounset", has_u), ("pipefail", has_pipefail)) if not ok]
        emit("safe.shell.strict_mode", rel, "fail", "strict mode incomplete: missing " + ", ".join(missing))
    for i, line in enumerate(lines, 1):
        m = re.search(r"#\s*shellcheck\s+disable=([A-Za-z0-9,]+)(.*)$", line)
        if not m:
            continue
        rest = m.group(2).strip()
        prev = lines[i - 2].strip() if i >= 2 else ""
        justified = len(re.sub(r"^[#\s-]+", "", rest)) >= 10 or (
            prev.startswith("#") and "shellcheck" not in prev and len(prev) > 12
        )
        emit(
            "safe.shell.suppressions",
            rel,
            "pass" if justified else "fail",
            f"suppression of {m.group(1)}" + (" with justification" if justified else " without justification"),
            line=i,
            codes=m.group(1),
        )


# ----------------------------------------------------------------------------------- launchd


def is_launchd(pl: Any) -> bool:
    return isinstance(pl, dict) and "Label" in pl and ("ProgramArguments" in pl or "Program" in pl)


def check_launchd(rel: str, pl: dict[str, Any]) -> None:
    label = str(pl.get("Label", ""))
    args = [str(a) for a in (pl.get("ProgramArguments") or [])]
    # launchd semantics: Program is the executable when present; otherwise ProgramArguments[0]. ProgramArguments
    # is always argv (argv[0] = ProgramArguments[0], even when Program is set).
    prog = str(pl.get("Program") or (args[0] if args else ""))
    shell_wrapped = os.path.basename(prog) in SHELLS and any(
        a == "-c" or (a.startswith("-") and not a.startswith("--") and "c" in a[1:]) for a in args[1:]
    )
    if not prog:
        emit("safe.launchd.program", rel, "fail", "job defines neither Program nor ProgramArguments")
    elif not prog.startswith("/"):
        emit("safe.launchd.program", rel, "fail", "program is not an absolute path", program=prog)
    elif shell_wrapped:
        emit("safe.launchd.program", rel, "fail", "job runs a shell with a command string", program=prog)
    else:
        emit("safe.launchd.program", rel, "pass", "absolute program path without a shell wrapper", program=prog)
    daemon = "LaunchDaemons" in rel or "UserName" in pl or "GroupName" in pl
    user = pl.get("UserName")
    if daemon and (user is None or str(user) == "root"):
        emit("safe.launchd.privilege", rel, "fail", "system job runs as root (no non-root UserName)")
    elif daemon:
        emit("safe.launchd.privilege", rel, "pass", f"system job runs as {user}")
    else:
        emit("safe.launchd.privilege", rel, "observation", "per-user agent or install location unknown")
    for key in ("StandardOutPath", "StandardErrorPath"):
        v = pl.get(key)
        if isinstance(v, str):
            if v.startswith(SHARED_TMP):
                emit("safe.launchd.output_paths", rel, "fail", f"{key} is in a shared temporary directory", path=v)
            else:
                emit("safe.launchd.output_paths", rel, "pass", f"{key} outside shared temporary directories", path=v)
    env = pl.get("EnvironmentVariables")
    if isinstance(env, dict):
        loader = sorted(k for k in env if str(k).startswith("DYLD_"))
        path_bad = [
            p for p in str(env.get("PATH", "")).split(":") if p and (not p.startswith("/") or p.startswith(SHARED_TMP))
        ]
        if loader or path_bad:
            emit(
                "safe.launchd.environment",
                rel,
                "fail",
                "loader variables or unsafe search-path entries",
                loader_variables=loader,
                path_entries=path_bad,
            )
        else:
            emit("safe.launchd.environment", rel, "pass", "no loader variables or unsafe search-path entries")
    keep = pl.get("KeepAlive")
    throttle = pl.get("ThrottleInterval")
    if keep is True and (not isinstance(throttle, int) or throttle < 10):
        emit(
            "safe.launchd.restart",
            rel,
            "fail",
            "unconditional KeepAlive without a throttle of at least 10 s",
            throttle=throttle,
        )
    elif keep is not None:
        emit("safe.launchd.restart", rel, "pass", "restart behaviour bounded", throttle=throttle)
    for key in ("WatchPaths", "QueueDirectories"):
        for raw in pl.get(key) or []:
            p = str(raw)
            emit(
                "safe.launchd.trigger_paths",
                rel,
                "fail" if p.startswith(SHARED_TMP) else "pass",
                f"{key} entry {'in' if p.startswith(SHARED_TMP) else 'outside'} a shared temporary directory",
                path=p,
            )
    stem = Path(rel).stem
    if not LABEL_RE.match(label):
        emit("safe.launchd.label", rel, "fail", "label is not a unique reverse-DNS name", label=label)
    else:
        emit(
            "safe.launchd.label",
            rel,
            "observation" if stem != label else "pass",
            "reverse-DNS label" + ("" if stem == label else " (file name differs)"),
            label=label,
        )


# -------------------------------------------------------------------------------- Info.plist


def is_info_plist(rel: str, pl: Any) -> bool:
    return isinstance(pl, dict) and (Path(rel).name == "Info.plist" or "CFBundleIdentifier" in pl)


def check_info(rel: str, pl: dict[str, Any]) -> None:
    ats = pl.get("NSAppTransportSecurity")
    arbitrary = isinstance(ats, dict) and any(
        ats.get(k) is True
        for k in ("NSAllowsArbitraryLoads", "NSAllowsArbitraryLoadsInWebContent", "NSAllowsArbitraryLoadsForMedia")
    )
    emit(
        "macos.infoplist.ats",
        rel,
        "fail" if arbitrary else "pass",
        "App Transport Security disabled globally" if arbitrary else "no global App Transport Security exception",
        ats_keys=sorted(ats) if isinstance(ats, dict) else [],
    )
    for k, v in sorted(pl.items()):
        if str(k).endswith("UsageDescription"):
            bad = not isinstance(v, str) or len(v.strip()) < 10 or bool(PLACEHOLDER_RE.match(v))
            emit(
                "macos.infoplist.purpose_strings",
                rel,
                "fail" if bad else "observation",
                f"{k} {'is empty or a placeholder' if bad else 'declared (use must be confirmed)'}",
                key=k,
            )
    handlers = [*(pl.get("CFBundleURLTypes") or []), *(pl.get("CFBundleDocumentTypes") or [])]
    if handlers:
        schemes = sorted(
            {
                str(s)
                for h in pl.get("CFBundleURLTypes") or []
                if isinstance(h, dict)
                for s in h.get("CFBundleURLSchemes") or []
            }
        )
        emit(
            "macos.infoplist.url_handlers",
            rel,
            "observation",
            "URL or document handlers declared (review input validation)",
            schemes=schemes,
            document_types=len(pl.get("CFBundleDocumentTypes") or []),
        )
    feed = pl.get("SUFeedURL")
    if isinstance(feed, str):
        if not feed.lower().startswith("https://"):
            emit("macos.infoplist.update_feed", rel, "fail", "update feed is not HTTPS", feed=feed)
        elif not pl.get("SUPublicEDKey"):
            emit("macos.infoplist.update_feed", rel, "fail", "update feed without a pinned EdDSA public key")
        else:
            emit("macos.infoplist.update_feed", rel, "pass", "HTTPS update feed with a pinned public key")


# ---------------------------------------------------------------------------------- codesign


MH_EXECUTE = 2


def macho_filetype(p: Path) -> int | None:
    """Mach-O ``filetype`` (MH_EXECUTE = 2) of a thin binary or the first slice of a universal binary."""
    try:
        with p.open("rb") as fh:
            head = fh.read(32)
            magic = head[:4]
            if magic in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
                return int.from_bytes(head[12:16], "little")
            if magic in (b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce"):
                return int.from_bytes(head[12:16], "big")
            if magic == b"\xca\xfe\xba\xbe":
                nfat = int.from_bytes(head[4:8], "big")
                if not 0 < nfat < 32:  # also rules out Java class files (same magic)
                    return None
                offset = int.from_bytes(head[16:20], "big")
                fh.seek(offset)
                inner = fh.read(16)
                if inner[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
                    return int.from_bytes(inner[12:16], "little")
    except OSError:
        return None
    return None


def codesign(args: list[str]) -> tuple[int, str, str]:
    p = subprocess.run(
        [CODESIGN, *args], capture_output=True, text=True, timeout=120, check=False, env={"PATH": "/usr/bin:/bin"}
    )
    return p.returncode, p.stdout, p.stderr


def check_artifact(root: Path) -> None:
    bundles = sorted({p for p in [root, *root.rglob("*.app")] if (p / "Contents" / "Info.plist").is_file()})
    for b in bundles:
        rel = str(b.relative_to(root)) or "."
        rc, _o, err = codesign(["--verify", "--deep", "--strict", "--verbose=2", str(b)])
        emit(
            "macos.codesign.verify",
            rel,
            "pass" if rc == 0 else "fail",
            "bundle signature valid (deep, strict)" if rc == 0 else "signature verification failed",
            message=err.strip()[-500:],
        )
    machos = []
    for p in files(root):
        try:
            with p.open("rb") as fh:
                if fh.read(4) in MACHO_MAGIC:
                    machos.append(p)
        except OSError:
            continue
    for p in machos:
        rel = str(p.relative_to(root))
        rc, _o, info = codesign(["-d", "--verbose=4", str(p)])
        if rc != 0:
            emit("macos.codesign.verify", rel, "fail", "executable is not signed", message=info.strip()[-300:])
            continue
        flags = re.search(r"flags=0x[0-9a-f]+\(([^)]*)\)", info)
        flag_names = flags.group(1).split(",") if flags else []
        team = re.search(r"TeamIdentifier=(\S+)", info)
        signed_by = "ad-hoc" if "adhoc" in flag_names else "identity"
        ftype = macho_filetype(p)
        if ftype != MH_EXECUTE:
            # the hardened runtime is a property of executables; libraries run under their host's runtime
            emit(
                "macos.codesign.hardened_runtime",
                rel,
                "observation",
                "not an executable (library or bundle code): hardened runtime not applicable",
                filetype=ftype,
            )
        else:
            emit(
                "macos.codesign.hardened_runtime",
                rel,
                "pass" if "runtime" in flag_names else "fail",
                "hardened runtime enabled" if "runtime" in flag_names else "hardened runtime not enabled",
                flags=flag_names,
                team=team.group(1) if team else None,
                signature=signed_by,
            )
        emit(
            "macos.codesign.identity",
            rel,
            "observation",
            f"signed by {signed_by}",
            team=team.group(1) if team else None,
        )
        stapled = "Notarization Ticket=stapled" in info
        emit(
            "macos.codesign.stapled_ticket",
            rel,
            "pass" if stapled else "fail",
            "notarization ticket stapled" if stapled else "no stapled notarization ticket",
            signature=signed_by,
        )
        rc, out, _e = codesign(["-d", "--entitlements", "-", "--xml", str(p)])
        ents = load_plist(out.encode()) if rc == 0 and out.strip() else {}
        ents = ents if isinstance(ents, dict) else {}
        emit(
            "macos.entitlements.inventory", rel, "observation", f"{len(ents)} entitlement(s)", entitlements=sorted(ents)
        )
        if ents.get("com.apple.security.cs.debugger") is True:
            emit(
                "macos.entitlements.debugger",
                rel,
                "observation",
                "may debug other processes (com.apple.security.cs.debugger): needs documented necessity",
            )
        dbg = [k for k in DEBUG_ENTITLEMENTS if ents.get(k) is True]
        emit(
            "macos.entitlements.debuggable",
            rel,
            "fail" if dbg else "pass",
            "debugging entitlement present" if dbg else "no debugging entitlement",
            entitlements=dbg,
        )
        exc = [k for k in RUNTIME_EXCEPTIONS if ents.get(k) is True]
        emit(
            "macos.entitlements.runtime_exceptions",
            rel,
            "fail" if exc else "pass",
            "hardened-runtime exception entitlements present" if exc else "no hardened-runtime exceptions",
            entitlements=exc,
        )
        if "/Contents/MacOS/" in "/" + rel:
            sandbox = ents.get("com.apple.security.app-sandbox") is True
            temp = sorted(k for k in ents if "temporary-exception" in k)
            emit(
                "macos.entitlements.app_sandbox",
                rel,
                "pass" if sandbox and not temp else "fail",
                "App Sandbox enabled"
                if sandbox and not temp
                else ("App Sandbox not enabled" if not sandbox else "temporary sandbox exceptions present"),
                temporary_exceptions=temp,
            )


def main(argv: list[str]) -> int:
    global _out  # noqa: PLW0603 - single output stream for this standalone script
    root, mode, out = Path(argv[0]), argv[1], Path(argv[2])
    with out.open("x", encoding="utf-8") as fh:
        _out = fh
        scanned = 0
        for p in files(root):
            rel = str(p.relative_to(root))
            data = read(p)
            if data is None:
                emit("safe.native.skipped", rel, "observation", "file too large or unreadable")
                continue
            scanned += 1
            interp = shell_interpreter(data, p.name)
            if interp is not None:
                check_shell(rel, data, interp)
                continue
            if p.suffix == ".plist" or p.name == "Info.plist":
                pl = load_plist(data)
                if pl is None:
                    emit("safe.native.parse_error", rel, "observation", "property list could not be parsed")
                elif is_launchd(pl):
                    check_launchd(rel, pl)
                elif is_info_plist(rel, pl):
                    check_info(rel, pl)
        if mode == "artifact":
            check_artifact(root)
        emit("safe.native.summary", ".", "observation", "scan complete", files_scanned=scanned)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
