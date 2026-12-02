"""Run FIRST's CVSS v4.0 reference implementation in isolation and return its answers.

The reference JavaScript is executed only when every file's SHA-256 equals the reviewed revision
(FIRSTdotorg/cvss-v4-calculator@c5b0d409ae9f57c44264c6ce5f27d89298e1d32a), by Apple's JavaScriptCore
shell (``jsc``, no network or file-write bindings), inside a deny-by-default Seatbelt profile that
permits reading only those files, the harness and the corpus, and writing nothing.
"""

from __future__ import annotations

import hashlib
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

JSC = Path("/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc")
HERE = Path(__file__).resolve().parent
REVISION = "FIRSTdotorg/cvss-v4-calculator@c5b0d409ae9f57c44264c6ce5f27d89298e1d32a"
#: SHA-256 of each reference file as reviewed (tables: pure data; cvss_score.js: functions only).
REVIEWED = {
    "cvss_lookup.js": "d533fe625d95e15b7b488a4bf93dab5f7df16b7e38b0c8ee01281d7b31a8165e",
    "max_composed.js": "be707cc82c17993a04a84e47b1a8aaa1d0d212b56852254659ce77fd7d959f63",
    "max_severity.js": "f838ecb41bfd5114456e7fa7df8a8449ca2735c176867886fa34bd011dee0b24",
    "cvss_score.js": "453ce6767b5c3939b51d1f21315f2649e47b5abeca674be287e94b524472a1bc",
}


@dataclass(frozen=True)
class RefResult:
    macrovector: str
    score: float
    raw: float | None


def _profile(paths: list[Path]) -> str:
    reads = " ".join(f'(literal "{p}")' for p in paths)
    return (
        '(version 1)\n(deny default)\n(import "system.sb")\n'
        f'(allow process-exec (literal "{JSC}") (literal "{JSC.resolve()}"))\n'
        f"(allow file-read* {reads})\n"
    )


def available(art_dir: Path) -> str | None:
    """None when the reference can run, else the reason it cannot."""
    if not JSC.is_file():
        return "JavaScriptCore shell not present"
    for name, sha in REVIEWED.items():
        p = art_dir / name
        if not p.is_file():
            return f"{name} missing"
        if hashlib.sha256(p.read_bytes()).hexdigest() != sha:
            return f"{name} differs from the reviewed revision; refusing to execute it"
    return None


def run_reference(art_dir: Path, vectors: list[str], *, timeout_s: float = 900) -> dict[str, RefResult]:
    reason = available(art_dir)
    if reason is not None:
        raise RuntimeError(reason)
    with tempfile.TemporaryDirectory(prefix="safe-cvss-ref-") as tmp:
        work = Path(tmp).resolve()
        js = work / "js"
        js.mkdir()
        for name in REVIEWED:  # private copies: the sandbox reads only these exact files
            (js / name).write_bytes((art_dir / name).read_bytes())
        corpus = work / "corpus.txt"
        corpus.write_text("\n".join(vectors) + "\n", encoding="ascii")
        harness = work / "harness.js"
        harness.write_bytes((HERE / "harness.js").read_bytes())
        profile = work / "profile.sb"
        profile.write_text(_profile([harness, corpus, js, *(js / n for n in REVIEWED)]), encoding="ascii")
        proc = subprocess.run(
            ["/usr/bin/sandbox-exec", "-f", str(profile), str(JSC), str(harness), "--", str(js), str(corpus)],
            capture_output=True,
            timeout=timeout_s,
            check=False,
            env={"PATH": "/usr/bin:/bin"},
            cwd=work,
        )
    if proc.returncode != 0:
        raise RuntimeError(f"reference run failed ({proc.returncode}): {proc.stderr[:500]!r} {proc.stdout[-500:]!r}")
    out: dict[str, RefResult] = {}
    for line in proc.stdout.decode("ascii").splitlines():
        vec, mv, score, raw = line.split("\t")
        out[vec] = RefResult(mv, float(score), float(raw) if raw else None)
    if len(out) != len(set(vectors)):
        raise RuntimeError(f"reference returned {len(out)} results for {len(set(vectors))} vectors")
    return out


def probe_isolation() -> dict[str, tuple[int, bytes]]:
    """Prove the profile's boundaries: reading an unlisted file and executing another binary fail."""
    results: dict[str, tuple[int, bytes]] = {}
    with tempfile.TemporaryDirectory(prefix="safe-cvss-probe-") as tmp:
        work = Path(tmp).resolve()
        secret = work / "not-allowlisted.txt"
        secret.write_text("SAFE-PROBE-CONTENT", encoding="ascii")
        probe = work / "probe.js"
        probe.write_text(f'print(read("{secret}"));', encoding="ascii")
        allowed = work / "allowed.js"
        allowed.write_text('print("ALLOWED-OK");', encoding="ascii")
        profile = work / "profile.sb"
        profile.write_text(_profile([probe, allowed]), encoding="ascii")
        for label, argv in {
            "allowed_script": [str(JSC), str(allowed)],
            "read_unlisted_file": [str(JSC), str(probe)],
            "exec_other_binary": ["/bin/sh", "-c", "true"],
        }.items():
            p = subprocess.run(
                ["/usr/bin/sandbox-exec", "-f", str(profile), *argv],
                capture_output=True,
                timeout=60,
                check=False,
                env={"PATH": "/usr/bin:/bin"},
                cwd=work,
            )
            results[label] = (p.returncode, p.stdout + p.stderr)
    return results
