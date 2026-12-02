#!/usr/bin/env python3
"""Public-release disclosure check for the SAFE repository.

Scans the working tree (default) and optionally every blob in Git history (--history) for
personal identifiers, secret-like strings and forbidden files, and runs Gitleaks when present.

M1 additions: SAFE runtime artifacts (state databases, WAL/SHM files, service records, CLI/launch
tokens, runner/service logs, coverage data, private configuration), SAFE-minted token formats,
e-mail addresses outside reserved example domains, absolute local paths in packaging metadata and
lockfiles, commit-metadata identity classes (``--history``), and built release artifacts
(``--artifacts DIR``: wheels and sdists are unpacked in memory and scanned).

Exit codes: 0 = every check ran and passed; 1 = findings; 2 = a mandatory check could not run
(a skipped check is never reported as a pass).

Standard library only. Identifiers of the local user (username, hostname, git e-mail, git name,
home directory) are read at run time and never written to output in full: matches are reported
as file:line with the identifier class, not the value.
"""

from __future__ import annotations

import argparse
import contextlib
import getpass
import os
import re
import shutil
import socket
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Default/generic device names are not personal identifiers (macOS may fall back to "Mac").
GENERIC_HOSTNAMES = {
    "localhost",
    "mac",
    "macbook",
    "macbook-air",
    "macbook-pro",
    "imac",
    "mac-mini",
    "mac-studio",
    "mac-pro",
    "ubuntu",
    "debian",
    "fedora",
    "linux",
    "runner",
}

# Placeholder names allowed after /Users/ or /home/ in documentation.
ALLOWED_HOME_NAMES = {"example", "Shared", "runner", "user", "you"}

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b")),
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}")),
    ("openai-key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9]{32,}")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("npm-token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("pypi-token", re.compile(r"\bpypi-[A-Za-z0-9_\-]{50,}")),
    ("safe-minted-token", re.compile(r"\bsafe[lsxc]_[A-Za-z0-9_\-]{40,}")),
    (
        "generic-secret-assignment",
        re.compile(
            r"(?i)\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\b\s*[:=]\s*"
            r"['\"]([A-Za-z0-9+/_\-]{16,})['\"]"
        ),
    ),
]

HOME_PATH = re.compile(r"(?:/Users|/home)/([A-Za-z0-9._-]+)(?=/|\b)")
# The top-level label must be alphabetic: "pkg@1.2.0" (a version pin) is not an e-mail address.
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63})\b")
# Reserved/placeholder domains (RFC 2606/6761) and non-personal service addresses.
ALLOWED_EMAIL_DOMAINS = (
    "example.com",
    "example.org",
    "example.net",
    "example.invalid",
    "example.test",
    "users.noreply.github.com",
    "anthropic.com",
)
LOCKFILE_ABSOLUTE_SOURCE = re.compile(r"(?:path|directory|editable)\s*=\s*\"/")

FORBIDDEN_NAME_PATTERNS = [
    re.compile(r"(^|/)\.env(\.(?!example$)[^/]+)?$"),
    re.compile(r"\.(db|sqlite|sqlite3|db-wal|db-shm|pem|key|p12|mobileprovision)$"),
    re.compile(r"(^|/)CLAUDE\.local\.md$"),
    re.compile(r"(^|/)\.claude/settings\.local\.json$"),
    re.compile(r"(^|/)(assessments|evidence|snapshots|reports-private|SecurityAssessments)/"),
    # SAFE runtime state (M1): never part of the repository or of release artifacts.
    re.compile(r"(^|/)state\.db(-wal|-shm)?$"),
    re.compile(r"(^|/)(service\.json|service\.lock|cli-token|launch-token)$"),
    re.compile(r"(^|/)runner-asm_[A-Za-z0-9]+-e\d+\.log$"),
    re.compile(r"(^|/)service\.log$"),
    re.compile(r"(^|/)snapshot-manifest\.json$"),
    re.compile(r"(^|/)\.coverage(\..*)?$"),
    re.compile(r"(^|/)(\.venv|__pycache__|\.pytest_cache|\.mypy_cache|\.ruff_cache|htmlcov)/"),
    re.compile(r"(^|/)Library/Application Support/SAFE/"),
    # Assessment evidence directories (<evidence_dir>/asm_<id>/{evidence,snapshot,tmp,quarantine}/).
    re.compile(r"(^|/)asm_[A-Za-z0-9]+/(evidence|snapshot|tmp|quarantine)/"),
    re.compile(r"(^|/)backups/state-[^/]*\.db"),
]

# Private network hostnames (mDNS / internal suffixes). Generic device names and code idioms such as
# ``threading.local`` or ``.env.local`` are excluded; the generic-hostname exception applies only to
# the *local machine's own* name, never to names written in content.
PRIVATE_HOSTNAME = re.compile(
    r"(?<![A-Za-z0-9.-])([A-Za-z0-9][A-Za-z0-9-]*)\.(?:local|lan|internal|corp|home\.arpa)"
    r"(?![A-Za-z0-9(_-])"
)
PRIVATE_HOSTNAME_ALLOWED_LABELS = GENERIC_HOSTNAMES | {
    "env",
    "threading",
    "claude",
    "settings",
    "example",
    "safe",
    "my-app",
    "myapp",
    "host",
    "printer",
    "config",
    # synthetic fixture already in Git history (tests)
    "alices-workstation",
}

# Owner-private terms (private project names, bundle identifiers, account names, private hosts) are kept
# OUTSIDE the repository and loaded at run time; values are never printed. One term per line, optional
# "class: term" prefix; blank lines and "#" comments are ignored.
DENYLIST_ENV = "SAFE_DISCLOSURE_DENYLIST"
DEFAULT_DENYLIST = Path.home() / "SecurityAssessments" / "planning" / "disclosure-denylist.txt"

TEXT_SKIP_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz", ".woff", ".woff2"}
# The canonical Apache-2.0 text is third-party content and carries no identifiers.
SKIP_FILES = {"LICENSE"}


@dataclass
class Finding:
    where: str
    kind: str


def local_identifiers() -> dict[str, str]:
    ids: dict[str, str] = {}
    with contextlib.suppress(Exception):
        ids["username"] = getpass.getuser()
    host = socket.gethostname().split(".")[0]
    if host and host.lower() not in GENERIC_HOSTNAMES:
        ids["hostname"] = host
    for key, label in (("user.email", "git-email"), ("user.name", "git-name")):
        try:
            value = subprocess.run(
                ["git", "config", "--get", key], capture_output=True, text=True, check=False, cwd=ROOT
            ).stdout.strip()
        except FileNotFoundError:
            value = ""
        if value:
            ids[label] = value
    return {k: v for k, v in ids.items() if len(v) >= 3}


def identifier_patterns(ids: dict[str, str]) -> list[tuple[str, re.Pattern[str]]]:
    pats = []
    for label, value in ids.items():
        flags = re.IGNORECASE if label in {"git-email", "hostname"} else 0
        pats.append((label, re.compile(r"(?<![A-Za-z0-9])" + re.escape(value) + r"(?![A-Za-z0-9])", flags)))
    return pats


def load_denylist(path: Path | None = None) -> tuple[list[tuple[str, re.Pattern[str]]], str]:
    """Return (patterns, source description). A missing default file is not an error."""
    if path is None:
        env = os.environ.get(DENYLIST_ENV)
        path = Path(env).expanduser() if env else DEFAULT_DENYLIST
        explicit = bool(env)
    else:
        explicit = True
    if not path.is_file():
        if explicit:
            raise FileNotFoundError(f"private denylist not found ({DENYLIST_ENV})")
        return [], "no private denylist configured"
    pats: list[tuple[str, re.Pattern[str]]] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        label, sep, term = line.partition(":")
        if not sep or " " in label.strip() or not term.strip():
            label, term = "term", line
        term = term.strip()
        if len(term) < 3:
            continue
        # Treat spaces, hyphens and underscores as interchangeable so "Example App" also matches
        # "example-app" and "example_app".
        body = r"[\s_-]?".join(re.escape(part) for part in re.split(r"[\s_-]+", term))
        pats.append(
            (
                f"private-term:{label.strip().lower()}",
                re.compile(r"(?<![A-Za-z0-9])" + body + r"(?![A-Za-z0-9])", re.IGNORECASE),
            )
        )
    return pats, f"private denylist: {len(pats)} term(s)"


def scan_text(name: str, text: str, id_pats: list[tuple[str, re.Pattern[str]]]) -> list[Finding]:
    out: list[Finding] = []
    lockfile = Path(name).name in ("uv.lock", "pyproject.toml", "package-lock.json")
    for lineno, line in enumerate(text.splitlines(), 1):
        where = f"{name}:{lineno}"
        for m in HOME_PATH.finditer(line):
            if m.group(1) not in ALLOWED_HOME_NAMES:
                out.append(Finding(where, "home-directory-path"))
        for m in EMAIL.finditer(line):
            domain = m.group(1).lower()
            if not any(domain == d or domain.endswith("." + d) for d in ALLOWED_EMAIL_DOMAINS):
                out.append(Finding(where, "email-address"))
        for m in PRIVATE_HOSTNAME.finditer(line):
            if m.group(1).lower() not in PRIVATE_HOSTNAME_ALLOWED_LABELS:
                out.append(Finding(where, "private-hostname"))
        if lockfile and LOCKFILE_ABSOLUTE_SOURCE.search(line):
            out.append(Finding(where, "absolute-local-path-in-packaging-metadata"))
        for label, pat in id_pats:
            if pat.search(line):
                kind = label if label.startswith("private-term:") else f"local-identifier:{label}"
                out.append(Finding(where, kind))
        for label, pat in SECRET_PATTERNS:
            if pat.search(line):
                out.append(Finding(where, f"secret-pattern:{label}"))
    return out


def forbidden_name(name: str) -> bool:
    return any(p.search(name) for p in FORBIDDEN_NAME_PATTERNS)


def is_git_repo() -> bool:
    return (ROOT / ".git").exists()


def tree_files() -> list[str]:
    if is_git_repo():
        res = subprocess.run(
            ["git", "ls-files", "-co", "--exclude-standard", "-z"], capture_output=True, check=True, cwd=ROOT
        )
        return [p for p in res.stdout.decode().split("\0") if p]
    files = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in {".git", ".venv", "node_modules"}]
        for f in filenames:
            files.append(str(Path(dirpath, f).relative_to(ROOT)))
    return files


def read_text(data: bytes) -> str | None:
    if b"\0" in data[:8192]:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def check_tree(id_pats) -> list[Finding]:
    findings: list[Finding] = []
    for rel in tree_files():
        if forbidden_name(rel):
            findings.append(Finding(rel, "forbidden-file"))
        if rel in SKIP_FILES or Path(rel).suffix.lower() in TEXT_SKIP_SUFFIXES:
            continue
        path = ROOT / rel
        if path.is_symlink():
            findings.append(Finding(rel, "symlink-in-repository"))
            continue
        if not path.is_file():
            continue
        text = read_text(path.read_bytes())
        if text is not None:
            findings.extend(scan_text(rel, text, id_pats))
    return findings


def check_history(id_pats) -> list[Finding]:
    findings: list[Finding] = []
    objs = subprocess.run(
        ["git", "rev-list", "--all", "--objects"], capture_output=True, text=True, check=True, cwd=ROOT
    ).stdout.splitlines()
    seen: set[str] = set()
    for line in objs:
        sha, _, name = line.partition(" ")
        if not name or sha in seen:
            continue
        seen.add(sha)
        kind = subprocess.run(
            ["git", "cat-file", "-t", sha], capture_output=True, text=True, check=True, cwd=ROOT
        ).stdout.strip()
        if kind != "blob":
            continue
        if forbidden_name(name):
            findings.append(Finding(f"history:{name}", "forbidden-file"))
        if Path(name).name in SKIP_FILES or Path(name).suffix.lower() in TEXT_SKIP_SUFFIXES:
            continue
        data = subprocess.run(["git", "cat-file", "-p", sha], capture_output=True, check=True, cwd=ROOT).stdout
        text = read_text(data)
        if text is not None:
            findings.extend(scan_text(f"history:{sha[:10]}:{name}", text, id_pats))
    findings.extend(check_commit_metadata(id_pats))
    return findings


def check_commit_metadata(id_pats) -> list[Finding]:
    """Author/committer e-mail addresses must be public (noreply or reserved) identities."""
    findings: list[Finding] = []
    res = subprocess.run(
        ["git", "log", "--all", "--format=%H%x09%ae%x09%ce"], capture_output=True, text=True, check=True, cwd=ROOT
    )
    for line in res.stdout.splitlines():
        sha, author, committer = line.split("\t")
        for role, email in (("author", author), ("committer", committer)):
            domain = email.rpartition("@")[2].lower()
            if not any(domain == d or domain.endswith("." + d) for d in ALLOWED_EMAIL_DOMAINS):
                findings.append(Finding(f"commit:{sha[:10]}", f"commit-{role}-email-not-public"))
    return findings


def check_artifacts(directory: Path, id_pats) -> list[Finding]:
    """Scan built wheels/sdists (and loose files) in ``directory`` without extracting to disk."""
    import tarfile
    import zipfile

    findings: list[Finding] = []
    if not directory.is_dir():
        return [Finding(str(directory), "artifact-directory-missing")]
    for art in sorted(directory.iterdir()):
        members: list[tuple[str, bytes]] = []
        if art.suffix in {".whl", ".zip"}:
            with zipfile.ZipFile(art) as z:
                members = [(i.filename, z.read(i)) for i in z.infolist() if not i.is_dir()]
        elif art.name.endswith((".tar.gz", ".tgz")):
            with tarfile.open(art) as t:
                for m in t.getmembers():
                    if m.issym() or m.islnk():
                        findings.append(Finding(f"{art.name}:{m.name}", "link-in-artifact"))
                    elif m.isfile():
                        f = t.extractfile(m)
                        members.append((m.name, f.read() if f else b""))
        elif art.is_file():
            members = [(art.name, art.read_bytes())]
        for name, data in members:
            where = f"{art.name}:{name}"
            if forbidden_name(name):
                findings.append(Finding(where, "forbidden-file"))
            if Path(name).name in SKIP_FILES or Path(name).suffix.lower() in TEXT_SKIP_SUFFIXES:
                continue
            text = read_text(data)
            if text is not None:
                findings.extend(scan_text(where, text, id_pats))
    return findings


def check_workflows() -> list[Finding]:
    findings: list[Finding] = []
    wf_dir = ROOT / ".github" / "workflows"
    if not wf_dir.is_dir():
        return findings
    for wf in sorted(wf_dir.glob("*.y*ml")):
        text = wf.read_text()
        rel = str(wf.relative_to(ROOT))
        if not re.search(r"^permissions:", text, re.M):
            findings.append(Finding(rel, "workflow-missing-top-level-permissions"))
        for m in re.finditer(r"uses:\s*([^\s#]+)", text):
            ref = m.group(1)
            if ref.startswith("./"):
                continue
            if not re.search(r"@[0-9a-f]{40}$", ref):
                findings.append(Finding(rel, f"workflow-action-not-sha-pinned:{ref}"))
        if "pull_request_target" in text:
            findings.append(Finding(rel, "workflow-uses-pull_request_target"))
        if "actions/checkout" in text and "persist-credentials: false" not in text:
            findings.append(Finding(rel, "workflow-checkout-persists-credentials"))
    return findings


def run_gitleaks(history: bool) -> tuple[str, str]:
    """Return (status, message); status is "clean", "leaks" or "not-run"."""
    exe = shutil.which("gitleaks")
    if not exe:
        return "not-run", "gitleaks not installed"
    cmds = [[exe, "dir", str(ROOT), "--no-banner", "--redact", "--exit-code", "1"]]
    if history and is_git_repo():
        cmds.append([exe, "git", str(ROOT), "--no-banner", "--redact", "--exit-code", "1"])
    for cmd in cmds:
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if res.returncode == 1:
            return "leaks", f"gitleaks {cmd[1]}: leaks found\n{res.stdout}{res.stderr}"
        if res.returncode != 0:
            return "not-run", f"gitleaks {cmd[1]} failed (exit {res.returncode}): {res.stderr.strip()[:300]}"
    return "clean", "gitleaks: no leaks found"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--history", action="store_true", help="also scan every blob in Git history")
    ap.add_argument("--artifacts", type=Path, help="also scan built release artifacts in this directory")
    args = ap.parse_args()

    id_pats = identifier_patterns(local_identifiers())
    try:
        deny_pats, deny_msg = load_denylist()
    except (OSError, UnicodeDecodeError) as exc:
        print(f"GAP      {exc}")
        print("RESULT   INCOMPLETE (a mandatory check did not run; this is not a pass)")
        return 2
    id_pats += deny_pats
    print(f"INFO     {deny_msg}")
    findings = check_tree(id_pats) + check_workflows()
    incomplete: list[str] = []
    if args.history:
        if is_git_repo():
            findings += check_history(id_pats)
        else:
            incomplete.append("history scan requested but this is not a Git repository")
    if args.artifacts is not None:
        findings += check_artifacts(args.artifacts, id_pats)

    status, msg = run_gitleaks(args.history)
    ran = status != "not-run"
    gitleaks_failed = status == "leaks"
    if not ran:
        incomplete.append(msg)

    for f in findings:
        print(f"FINDING  {f.kind:45} {f.where}")
    print(("GITLEAKS " if ran else "GAP      ") + msg.splitlines()[0])
    for gap in incomplete:
        if gap != msg:
            print(f"GAP      {gap}")

    if findings or gitleaks_failed:
        print(f"RESULT   FAIL ({len(findings)} finding(s){', gitleaks leaks' if gitleaks_failed else ''})")
        return 1
    if incomplete:
        print("RESULT   INCOMPLETE (a mandatory check did not run; this is not a pass)")
        return 2
    scope = (
        "tree" + (" + history + commit metadata" if args.history else "") + (" + artifacts" if args.artifacts else "")
    )
    print(f"RESULT   PASS ({scope}, workflows, gitleaks)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
