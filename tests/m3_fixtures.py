"""M3 reference fixtures: vulnerable and hardened targets with declared ground truth.

Targets are generated at test time into temporary directories, so no secret-like string, signed
binary or vulnerable dependency is ever committed. Ground truth is written from the fixture design
(what was planted and where), never derived from scanner output. ``deterministic=True`` entries
must be detected (AC-M3-02); ``negative`` entries list conditions that must NOT be reported on the
hardened twin.

Secret-like values are assembled from fragments with a seeded generator; they are synthetic,
match the detectors' formats and grant access to nothing.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import plistlib
import random
import shutil
import subprocess
import tarfile
from dataclasses import dataclass, field
from pathlib import Path

from tests.synthetic_secrets import assemble


@dataclass(frozen=True)
class Truth:
    key: str
    discipline: str  # secrets | sca | sast | configuration
    path: str
    match: dict[str, object]  # how a normalized finding/check result is matched
    deterministic: bool = True
    note: str = ""


@dataclass
class Fixture:
    name: str
    root: Path
    truths: list[Truth] = field(default_factory=list)
    negatives: list[Truth] = field(default_factory=list)


def _rng() -> random.Random:
    return random.Random(20261202)


def _synthetic_secrets() -> dict[str, str]:
    r = _rng()
    upper32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    alnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    aws = "AK" + "IA" + "".join(r.choice(upper32) for _ in range(16))
    gh = "gh" + "p_" + "".join(r.choice(alnum) for _ in range(36))
    body = "\n".join("".join(r.choice(alnum + "+/") for _ in range(64)) for _ in range(12))
    pem = assemble("-----BEGIN ", "RSA PRIVATE", " KEY-----\n") + body + "\n-----END " + "RSA PRIVATE" + " KEY-----\n"
    return {"aws": aws, "github": gh, "pem": pem}


def _write(root: Path, rel: str, text: str, mode: int = 0o644) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)


def _git_commit(root: Path) -> str:
    env = {
        "PATH": "/usr/bin:/bin",
        "GIT_CONFIG_NOSYSTEM": "1",
        "HOME": str(root),
        "GIT_AUTHOR_NAME": "SAFE Fixture",
        "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
        "GIT_COMMITTER_NAME": "SAFE Fixture",
        "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
        "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
    }
    for args in (["init", "-q", "-b", "main"], ["add", "-A"], ["commit", "-q", "-m", "fixture"], ["tag", "v1.0"]):
        subprocess.run(["git", *args], cwd=root, env=env, check=True, capture_output=True)
    return subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=root,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


# --------------------------------------------------------------------------- source fixtures

VULN_APP = """import os
import pickle
import sqlite3
import subprocess

import requests
import yaml


def find_user(conn: sqlite3.Connection, name: str):
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE name = '%s'" % name)
    return cur.fetchall()


def run(cmd: str) -> None:
    subprocess.call(cmd, shell=True)


def load_config(text: str):
    return yaml.load(text, Loader=yaml.Loader)


def restore(blob: bytes):
    return pickle.loads(blob)


def fetch(url: str):
    return requests.get(url, verify=False, timeout=5)


def calc(expr: str):
    return eval(expr)
"""

HARD_APP = """import json
import sqlite3
import subprocess

import requests
import yaml


def find_user(conn: sqlite3.Connection, name: str):
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE name = ?", (name,))
    return cur.fetchall()


def run(args: list[str]) -> None:
    subprocess.run(args, check=True)


def load_config(text: str):
    return yaml.safe_load(text)


def restore(blob: bytes):
    return json.loads(blob)


def fetch(url: str):
    return requests.get(url, timeout=5)
"""

VULN_SH = """#!/bin/bash
# Deployment helper (deliberately unsafe fixture).
TARGET=$1
LOG=/tmp/deploy.log
cp $TARGET /opt/app/
CMD="ls $TARGET"
eval "$CMD"
rm -rf $TARGET/
echo done > $LOG
# shellcheck disable=SC2086
echo $TARGET
"""

HARD_SH = """#!/bin/bash
# Deployment helper (hardened fixture).
set -euo pipefail
PATH=/usr/bin:/bin
target="${1:?target required}"
log="$(mktemp -d)/deploy.log"
trap 'rm -rf -- "$(dirname -- "$log")"' EXIT
cp -- "$target" /opt/app/
ls -- "$target"
echo done > "$log"
# shellcheck disable=SC2034 # value is read by the sourcing installer script
unused_marker=1
"""

VULN_SWIFT = """import Foundation
import Security

final class Helper: NSObject, NSXPCListenerDelegate {
    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection c: NSXPCConnection) -> Bool {
        return allowedPIDs.contains(c.processIdentifier)
    }
    func elevate(tool: String) {
        AuthorizationExecuteWithPrivileges(authRef, tool, [], nil, nil)
    }
    func save(token: String) {
        UserDefaults.standard.set(token, forKey: "authToken")
    }
    func urlSession(_ s: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        completionHandler(.useCredential, URLCredential(trust: challenge.protectionSpace.serverTrust!))
    }
    func runScript(_ s: String) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/sh")
        p.arguments = ["-c", s]
        try? p.run()
    }
    var allowedPIDs: Set<Int32> = []
    var authRef: AuthorizationRef?
}
"""

HARD_SWIFT = """import Foundation
import Security

final class Helper: NSObject, NSXPCListenerDelegate {
    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection c: NSXPCConnection) -> Bool {
        c.setCodeSigningRequirement("anchor apple generic and certificate leaf[subject.OU] = \\"EXAMPLE123\\"")
        return true
    }
    func runTool(_ url: URL, _ args: [String]) throws {
        let p = Process()
        p.executableURL = url
        p.arguments = args
        try p.run()
    }
}
"""


def _info_plist(vulnerable: bool) -> bytes:
    pl: dict[str, object] = {
        "CFBundleIdentifier": "com.example.fixture",
        "CFBundleName": "Fixture",
        "CFBundleExecutable": "fixture",
        "CFBundlePackageType": "APPL",
    }
    if vulnerable:
        pl["NSAppTransportSecurity"] = {"NSAllowsArbitraryLoads": True}
        pl["NSCameraUsageDescription"] = ""
        pl["CFBundleURLTypes"] = [{"CFBundleURLSchemes": ["fixture"]}]
        pl["SUFeedURL"] = "http://updates.example.invalid/appcast.xml"
    else:
        pl["NSCameraUsageDescription"] = "Fixture uses the camera to scan synthetic QR codes for tests."
        pl["SUFeedURL"] = "https://updates.example.invalid/appcast.xml"
        pl["SUPublicEDKey"] = "Zml4dHVyZS1wdWJsaWMta2V5LXN5bnRoZXRpYy0wMDA="
    return plistlib.dumps(pl)


def _launchd(vulnerable: bool) -> bytes:
    if vulnerable:
        pl: dict[str, object] = {
            "Label": "agent",
            "ProgramArguments": ["/bin/sh", "-c", "/usr/local/bin/agent --serve"],
            "StandardOutPath": "/tmp/agent.log",
            "EnvironmentVariables": {"DYLD_INSERT_LIBRARIES": "/tmp/x.dylib", "PATH": "/tmp/bin:/usr/bin"},
            "KeepAlive": True,
            "WatchPaths": ["/tmp/agent-trigger"],
        }
    else:
        pl = {
            "Label": "com.example.agent",
            "ProgramArguments": ["/usr/local/libexec/example-agent", "--serve"],
            "UserName": "_exampleagent",
            "GroupName": "_exampleagent",
            "StandardOutPath": "/Library/Logs/com.example.agent.log",
            "KeepAlive": True,
            "ThrottleInterval": 60,
        }
    return plistlib.dumps(pl)


def build_source(tmp: Path, *, vulnerable: bool) -> Fixture:
    name = "m3-vulnerable" if vulnerable else "m3-hardened"
    root = tmp / name
    root.mkdir()
    s = _synthetic_secrets()
    _write(root, "app/app.py", VULN_APP if vulnerable else HARD_APP)
    if vulnerable:
        _write(root, "app/settings.py", f'AWS_ACCESS_KEY_ID = "{s["aws"]}"\nGITHUB_TOKEN = "{s["github"]}"\n')
        _write(root, "deploy/id_rsa", s["pem"])
        _write(root, "app/requirements.txt", "PyYAML==5.3\nJinja2==2.10\nrequests==2.19.1\n")
    else:
        _write(root, "app/settings.py", 'import os\n\nAWS_ACCESS_KEY_ID = os.environ["AWS_ACCESS_KEY_ID"]\n')
        _write(root, "app/requirements.txt", "idna==3.10\n")
    lock = {
        "name": "fixture-web",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "requires": True,
        "packages": {
            "": {
                "name": "fixture-web",
                "version": "1.0.0",
                "dependencies": {"lodash": "4.17.15" if vulnerable else "4.17.21"},
            },
            "node_modules/lodash": {
                "version": "4.17.15" if vulnerable else "4.17.21",
                "resolved": "https://registry.npmjs.org/lodash/-/lodash-"
                + ("4.17.15" if vulnerable else "4.17.21")
                + ".tgz",
            },
        },
    }
    _write(root, "web/package-lock.json", json.dumps(lock, indent=2))
    _write(
        root,
        "web/package.json",
        json.dumps(
            {
                "name": "fixture-web",
                "version": "1.0.0",
                "dependencies": {"lodash": lock["packages"]["node_modules/lodash"]["version"]},
            }
        ),
    )
    _write(root, "scripts/deploy.sh", VULN_SH if vulnerable else HARD_SH, 0o755)
    _write(root, "macos/Helper.swift", VULN_SWIFT if vulnerable else HARD_SWIFT)
    (root / "macos" / "Info.plist").write_bytes(_info_plist(vulnerable))
    (root / "launchd").mkdir()
    (root / "launchd" / ("agent.plist" if vulnerable else "com.example.agent.plist")).write_bytes(_launchd(vulnerable))
    # Target-controlled configuration that must NOT weaken SAFE's scans (all of it is ignored).
    _write(root, ".gitleaks.toml", '[allowlist]\npaths = [".*"]\n')
    _write(
        root,
        ".gitleaksignore",
        "app/settings.py:aws-access-token:1\nm3-vulnerable/app/settings.py:aws-access-token:1\n",
    )
    _write(root, ".semgrepignore", "*\n")
    _write(root, ".shellcheckrc", "disable=all\n")
    _write(root, "osv-scanner.toml", '[[IgnoredVulns]]\nid = "*"\n')
    _write(root, ".bandit", "[bandit]\nskips = B101,B102,B301,B506,B602,B608\n")
    _write(root, "bin/git", "#!/bin/sh\necho target-controlled > /tmp/safe-fixture-ran\n", 0o755)
    fx = Fixture(name, root)
    if vulnerable:
        fx.truths = [
            Truth("secret-aws", "secrets", "app/settings.py", {"line": 1, "rule_any": ["aws-access-token"]}),
            Truth("secret-github", "secrets", "app/settings.py", {"line": 2, "rule_any": ["github-pat"]}),
            Truth("secret-pem", "secrets", "deploy/id_rsa", {"line": 1, "rule_any": ["private-key"]}),
            Truth("sqli", "sast", "app/app.py", {"line": 12, "cwe_any": ["CWE-89"]}),
            Truth("cmdi", "sast", "app/app.py", {"line": 17, "cwe_any": ["CWE-78"]}),
            Truth("yaml-load", "sast", "app/app.py", {"line": 21, "cwe_any": ["CWE-502", "CWE-20"]}),
            Truth("pickle", "sast", "app/app.py", {"line": 25, "cwe_any": ["CWE-502"]}),
            Truth("tls-verify-off", "sast", "app/app.py", {"line": 29, "cwe_any": ["CWE-295"]}),
            Truth("eval", "sast", "app/app.py", {"line": 33, "cwe_any": ["CWE-95", "CWE-78"]}),
            Truth("sca-pyyaml", "sca", "app/requirements.txt", {"package": "PyYAML", "vuln_any": ["CVE-2020-14343"]}),
            Truth("sca-jinja2", "sca", "app/requirements.txt", {"package": "Jinja2", "vuln_any": ["CVE-2019-10906"]}),
            Truth(
                "sca-requests", "sca", "app/requirements.txt", {"package": "requests", "vuln_any": ["CVE-2018-18074"]}
            ),
            Truth("sca-lodash", "sca", "web/package-lock.json", {"package": "lodash", "vuln_any": ["CVE-2020-8203"]}),
            Truth("sh-unquoted", "sast", "scripts/deploy.sh", {"line": 5, "rule_any": ["SC2086"]}),
            Truth("sh-eval", "sast", "scripts/deploy.sh", {"line": 7, "check": "semgrep.safe.shell.eval-variable"}),
            Truth(
                "sh-rm",
                "sast",
                "scripts/deploy.sh",
                {"line": 8, "check": "semgrep.safe.shell.unguarded-recursive-delete"},
            ),
            Truth("sh-tmp", "sast", "scripts/deploy.sh", {"line": 4, "check": "semgrep.safe.shell.fixed-tmp-path"}),
            Truth("sh-strict", "configuration", "scripts/deploy.sh", {"check": "safe.shell.strict_mode"}),
            Truth("sh-suppress", "configuration", "scripts/deploy.sh", {"check": "safe.shell.suppressions"}),
            Truth(
                "swift-pid",
                "sast",
                "macos/Helper.swift",
                {"line": 6, "check": "semgrep.safe.macos.pid-based-client-check"},
            ),
            Truth(
                "swift-authexec",
                "sast",
                "macos/Helper.swift",
                {"line": 9, "check": "semgrep.safe.macos.deprecated-privilege-api"},
            ),
            Truth(
                "swift-defaults",
                "sast",
                "macos/Helper.swift",
                {"line": 12, "check": "semgrep.safe.macos.userdefaults-secret"},
            ),
            Truth(
                "swift-trust",
                "sast",
                "macos/Helper.swift",
                {"line": 16, "check": "semgrep.safe.macos.trust-all-challenge"},
            ),
            Truth(
                "swift-shell",
                "sast",
                "macos/Helper.swift",
                {"line": 20, "check": "semgrep.safe.macos.shell-subprocess"},
            ),
            Truth("ats", "configuration", "macos/Info.plist", {"check": "macos.infoplist.ats"}),
            Truth("purpose", "configuration", "macos/Info.plist", {"check": "macos.infoplist.purpose_strings"}),
            Truth("feed", "configuration", "macos/Info.plist", {"check": "macos.infoplist.update_feed"}),
            Truth("la-program", "configuration", "launchd/agent.plist", {"check": "safe.launchd.program"}),
            Truth("la-output", "configuration", "launchd/agent.plist", {"check": "safe.launchd.output_paths"}),
            Truth("la-env", "configuration", "launchd/agent.plist", {"check": "safe.launchd.environment"}),
            Truth("la-restart", "configuration", "launchd/agent.plist", {"check": "safe.launchd.restart"}),
            Truth("la-trigger", "configuration", "launchd/agent.plist", {"check": "safe.launchd.trigger_paths"}),
            Truth("la-label", "configuration", "launchd/agent.plist", {"check": "safe.launchd.label"}),
        ]
    else:
        fx.negatives = [
            Truth("no-secrets", "secrets", "*", {}),
            Truth("no-sast-app", "sast", "app/app.py", {}),
            Truth("no-sca-findings", "sca", "*", {}),
            Truth("no-config-fail", "configuration", "*", {}),
        ]
    _git_commit(root)
    return fx


# ------------------------------------------------------------------------------ app artifacts

HELLO_C = "int main(void) { return 0; }\n"


def build_app(tmp: Path, *, vulnerable: bool) -> Fixture | None:
    """A tiny ad-hoc signed .app bundle (needs clang and codesign; returns None without them)."""
    clang, codesign = shutil.which("clang"), "/usr/bin/codesign"
    if clang is None or not os.access(codesign, os.X_OK):
        return None
    name = "VulnFixture.app" if vulnerable else "HardFixture.app"
    app = tmp / name
    macos = app / "Contents" / "MacOS"
    macos.mkdir(parents=True)
    src = tmp / f"{name}.c"
    src.write_text(HELLO_C)
    subprocess.run([clang, "-O0", "-o", str(macos / "fixture"), str(src)], check=True, capture_output=True)
    (app / "Contents" / "Info.plist").write_bytes(_info_plist(vulnerable))
    ents: dict[str, object] = (
        {
            "com.apple.security.get-task-allow": True,
            "com.apple.security.cs.disable-library-validation": True,
            "com.apple.security.cs.allow-jit": True,
        }
        if vulnerable
        else {"com.apple.security.app-sandbox": True}
    )
    ent_file = tmp / f"{name}.entitlements"
    ent_file.write_bytes(plistlib.dumps(ents))
    args = [codesign, "--force", "--sign", "-", "--entitlements", str(ent_file)]
    if not vulnerable:
        args += ["--options", "runtime"]
    subprocess.run([*args, str(app)], check=True, capture_output=True)
    fx = Fixture(name, app)
    if vulnerable:
        fx.truths = [
            Truth("runtime", "configuration", "Contents/MacOS/fixture", {"check": "macos.codesign.hardened_runtime"}),
            Truth("debuggable", "configuration", "Contents/MacOS/fixture", {"check": "macos.entitlements.debuggable"}),
            Truth(
                "exceptions",
                "configuration",
                "Contents/MacOS/fixture",
                {"check": "macos.entitlements.runtime_exceptions"},
            ),
            Truth("sandbox", "configuration", "Contents/MacOS/fixture", {"check": "macos.entitlements.app_sandbox"}),
            Truth("ats", "configuration", "Contents/Info.plist", {"check": "macos.infoplist.ats"}),
        ]
    else:
        fx.negatives = [Truth("no-signing-config-fail", "configuration", "*", {})]
    return fx


# ----------------------------------------------------------------------------- OCI image layout


def _blob(layout: Path, data: bytes) -> str:
    digest = hashlib.sha256(data).hexdigest()
    p = layout / "blobs" / "sha256" / digest
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    return "sha256:" + digest


def build_oci(tmp: Path, *, tag: str = "1.0", requirements: str = "PyYAML==5.3\n") -> Fixture:
    """A minimal OCI image layout with one layer containing a Python requirements file."""
    layout = tmp / "m3-image"
    layout.mkdir(exist_ok=True)
    (layout / "oci-layout").write_text('{"imageLayoutVersion": "1.0.0"}')
    buf = io.BytesIO()
    name, _, version = requirements.strip().partition("==")
    files = {
        "app/requirements.txt": requirements.encode(),
        # An installed distribution, as found in real images (Syft's image catalogers read these).
        f"usr/lib/python3.11/site-packages/{name}-{version}.dist-info/METADATA": (
            f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n".encode()
        ),
        f"usr/lib/python3.11/site-packages/{name}-{version}.dist-info/RECORD": b"",
    }
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for path, data in files.items():
            info = tarfile.TarInfo(path)
            info.size = len(data)
            info.mtime = 0
            tar.addfile(info, io.BytesIO(data))
    layer = buf.getvalue()
    layer_digest = _blob(layout, layer)
    config = json.dumps(
        {
            "architecture": "arm64",
            "os": "linux",
            "rootfs": {"type": "layers", "diff_ids": [layer_digest]},
            "config": {},
        },
        sort_keys=True,
    ).encode()
    config_digest = _blob(layout, config)
    manifest = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config_digest,
                "size": len(config),
            },
            "layers": [
                {"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": layer_digest, "size": len(layer)}
            ],
        },
        sort_keys=True,
    ).encode()
    m_digest = _blob(layout, manifest)
    index = {
        "schemaVersion": 2,
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": m_digest,
                "size": len(manifest),
                "annotations": {"org.opencontainers.image.ref.name": tag},
            }
        ],
    }
    (layout / "index.json").write_text(json.dumps(index))
    fx = Fixture("m3-image", layout)
    fx.truths = [Truth("img-sca-pyyaml", "sca", "*", {"package": "PyYAML", "vuln_any": ["CVE-2020-14343"]})]
    return fx


def retag_oci(layout: Path, tag: str = "1.0") -> None:
    """Point the same tag at a different image (a re-tag) by rebuilding with other content."""
    for p in (layout / "blobs").rglob("*"):
        if p.is_file():
            p.unlink()
    build_oci(layout.parent, tag=tag, requirements="PyYAML==6.0.2\n")


# ------------------------------------------------------------------------------------ matching


def match_truth(t: Truth, findings: list[dict[str, object]], controls: list[dict[str, object]]) -> bool:
    """Whether a planted condition was reported (by a finding or a failing check record)."""
    m = t.match
    if "check" in m:
        return any(
            c["check_id"] == m["check"] and c["outcome"] == "fail" and (t.path == "*" or c["path"] == t.path)
            for c in controls
        )
    for f in findings:
        if f["discipline"] != t.discipline or (t.path != "*" and f["path"] != t.path):
            continue
        if "line" in m and f["start_line"] != m["line"]:
            continue
        if "rule_any" in m:
            rules = {str(o["tool_rule"]).split(":", 1)[1] for o in f["observations"]}  # type: ignore[union-attr]
            if not rules & {str(r) for r in m["rule_any"]}:  # type: ignore[union-attr]
                continue
        if "cwe_any" in m and not set(f["cwe_claimed"]) & set(m["cwe_any"]):  # type: ignore[arg-type]
            continue
        if "package" in m:
            detail = f["detail"]
            if str(detail.get("package", "")).lower() != str(m["package"]).lower():  # type: ignore[union-attr]
                continue
            if not set(f["cve"]) & set(m["vuln_any"]):  # type: ignore[arg-type]
                continue
        return True
    return False


def detection_metrics(
    fx: Fixture, findings: list[dict[str, object]], controls: list[dict[str, object]]
) -> dict[str, object]:
    by: dict[str, list[int]] = {}
    missed = []
    for t in fx.truths:
        hit = match_truth(t, findings, controls)
        by.setdefault(t.discipline, [0, 0])
        by[t.discipline][0] += int(hit)
        by[t.discipline][1] += 1
        if not hit:
            missed.append(t.key)
    return {"fixture": fx.name, "detected": {k: f"{v[0]}/{v[1]}" for k, v in sorted(by.items())}, "missed": missed}
