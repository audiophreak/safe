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
# Exact non-personal service addresses allowed as commit author/committer only (never in file content):
# GitHub writes this committer on merges made through its web interface or API.
ALLOWED_COMMIT_EMAILS = ("noreply" + "@" + "github.com",)  # split so file content stays free of addresses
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
        user = getpass.getuser()
        # CI service accounts ("runner") are generic words, not personal identifiers; real home paths are still
        # caught by the home-directory check.
        if user.lower() not in GENERIC_HOSTNAMES:
            ids["username"] = user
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


def public_commit_email(email: str) -> bool:
    """A commit identity is public if it is a reserved/noreply domain or an exact allowed service address."""
    if email.lower() in ALLOWED_COMMIT_EMAILS:
        return True
    domain = email.rpartition("@")[2].lower()
    return any(domain == d or domain.endswith("." + d) for d in ALLOWED_EMAIL_DOMAINS)


def check_commit_metadata(id_pats) -> list[Finding]:
    """Author/committer e-mail addresses must be public (noreply or reserved) identities."""
    findings: list[Finding] = []
    res = subprocess.run(
        ["git", "log", "--all", "--format=%H%x09%ae%x09%ce"], capture_output=True, text=True, check=True, cwd=ROOT
    )
    for line in res.stdout.splitlines():
        sha, author, committer = line.split("\t")
        for role, email in (("author", author), ("committer", committer)):
            if not public_commit_email(email):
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


def compiled_string_constants(source: str, name: str) -> list[str]:
    """Every str/bytes constant of a Python file *as compiled* (after CPython's constant folding).

    ``"gh" + "p_" + "x" * 36`` is folded into one constant in ``__pycache__/*.pyc``; scanning only the source
    misses it. ``compile`` parses and folds without executing anything.
    """
    try:
        code = compile(source, name, "exec", dont_inherit=True, optimize=0)
    except (SyntaxError, ValueError):
        return []
    out: list[str] = []
    stack = [code]
    while stack:
        co = stack.pop()
        for c in co.co_consts:
            if isinstance(c, str):
                out.append(c)
            elif isinstance(c, bytes):
                out.append(c.decode("latin-1"))
            elif isinstance(c, tuple | frozenset):
                out.extend(x if isinstance(x, str) else x.decode("latin-1") for x in c if isinstance(x, str | bytes))
            elif hasattr(c, "co_consts"):
                stack.append(c)
    return out


def check_compiled_constants(files: list[tuple[str, str]]) -> list[Finding]:
    """Secret-shaped values that appear only after compilation (e.g. split-literal test fixtures)."""
    findings: list[Finding] = []
    for rel, source in files:
        for const in compiled_string_constants(source, rel):
            for label, pat in SECRET_PATTERNS:
                if pat.search(const):
                    findings.append(Finding(f"{rel}:compiled-constant", f"secret-pattern-in-compiled-constant:{label}"))
    return findings


def publishable_python_sources() -> list[tuple[str, str]]:
    out = []
    for rel in tree_files():
        path = ROOT / rel
        if rel.endswith(".py") and path.is_file() and not path.is_symlink():
            out.append((rel, path.read_text(encoding="utf-8", errors="replace")))
    return out


@dataclass
class Leak:
    scope: str
    rule: str
    file: str
    line: int
    fingerprint: str  # SHA-256 prefix of the matched value: correlates findings without revealing them
    ignored: bool = False


def _safe_member_path(name: str) -> str | None:
    parts = [p for p in name.replace("\\", "/").split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts) or name.startswith("/"):
        return None
    return "/".join(parts)


def _stage_publishable(stage: Path) -> None:
    """Copy the publishable file set, plus the compiled-constant view of each Python file, into ``stage``."""
    for rel in tree_files():
        src = ROOT / rel
        if src.is_symlink() or not src.is_file():
            continue
        dest = stage / "tree" / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dest)
    for rel, source in publishable_python_sources():
        consts = compiled_string_constants(source, rel)
        if consts:
            dest = stage / "compiled-constants" / (rel + ".txt")
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text("\n".join(consts), encoding="utf-8", errors="replace")


def _stage_artifacts(directory: Path, stage: Path) -> None:
    import tarfile
    import zipfile

    for art in sorted(directory.iterdir()):
        members: list[tuple[str, bytes]] = []
        if art.suffix in {".whl", ".zip"}:
            with zipfile.ZipFile(art) as z:
                members = [(i.filename, z.read(i)) for i in z.infolist() if not i.is_dir()]
        elif art.name.endswith((".tar.gz", ".tgz")):
            with tarfile.open(art) as t:
                for m in t.getmembers():
                    if m.isfile() and (f := t.extractfile(m)) is not None:
                        members.append((m.name, f.read()))
        elif art.is_file():
            members = [(art.name, art.read_bytes())]
        for name, data in members:
            rel = _safe_member_path(name)
            if rel is None:
                continue
            dest = stage / art.name / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)


def _gitleaks(exe: str, mode: str, target: Path, scope: str, report_dir: Path) -> tuple[str, list[Leak], str]:
    """Run one gitleaks scan; return (status, leaks, message). The raw report stays in a private temp dir."""
    report = report_dir / f"{scope}.json"
    cmd = [
        exe,
        mode,
        str(target),
        "--no-banner",
        "--exit-code",
        "1",
        "--report-format",
        "json",
        "--report-path",
        str(report),
        "--log-level",
        "error",
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode not in (0, 1):
        return "not-run", [], f"gitleaks {scope} failed (exit {res.returncode}): {res.stderr.strip()[:300]}"
    leaks: list[Leak] = []
    if res.returncode == 1:
        import hashlib
        import json

        try:
            raw = json.loads(report.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return "not-run", [], f"gitleaks {scope}: leaks reported but the report could not be read"
        for item in raw:
            secret = str(item.get("Secret") or item.get("Match") or "")
            leaks.append(
                Leak(
                    scope=scope,
                    rule=str(item.get("RuleID", "?")),
                    file=str(item.get("File", "?")),
                    line=int(item.get("StartLine", 0) or 0),
                    fingerprint=hashlib.sha256(secret.encode()).hexdigest()[:12],
                )
            )
        return "leaks", leaks, f"gitleaks {scope}: leaks found ({len(leaks)})"
    return "clean", [], f"gitleaks {scope}: no leaks found"


def _git_ignored(paths: list[str]) -> set[str]:
    if not paths or not is_git_repo():
        return set()
    res = subprocess.run(
        ["git", "check-ignore", "--no-index", "--stdin", "-z"],
        input="\0".join(paths) + "\0",
        capture_output=True,
        text=True,
        check=False,
        cwd=ROOT,
    )
    return {p for p in res.stdout.split("\0") if p}


def run_gitleaks(history: bool, artifacts: Path | None = None) -> list[tuple[str, list[Leak], str]]:
    """Run gitleaks over every scope; return [(status, leaks, message)] with status clean/leaks/not-run.

    Scopes: ``tree`` (exactly the publishable file set, plus the compiled-constant view of each Python file),
    ``workspace`` (the whole working directory including git-ignored files: build output, caches, virtual
    environments; a leak there is never published but is still reported and fails the check), ``history``
    (every commit) and ``artifacts`` (the contents of built wheels/sdists).
    """
    import tempfile

    exe = shutil.which("gitleaks")
    if not exe:
        return [("not-run", [], "gitleaks not installed")]
    results: list[tuple[str, list[Leak], str]] = []
    with tempfile.TemporaryDirectory(prefix="safe-disclosure-") as tmp:  # mode 0700
        tmpdir = Path(tmp)
        reports = tmpdir / "reports"
        reports.mkdir()
        stage = tmpdir / "publishable"
        stage.mkdir()
        _stage_publishable(stage)
        status, leaks, msg = _gitleaks(exe, "dir", stage, "tree", reports)
        for leak in leaks:
            leak.file = os.path.relpath(leak.file, stage) if os.path.isabs(leak.file) else leak.file
        results.append((status, leaks, msg))
        status, leaks, msg = _gitleaks(exe, "dir", ROOT, "workspace", reports)
        for leak in leaks:
            leak.file = os.path.relpath(leak.file, ROOT) if os.path.isabs(leak.file) else leak.file
        ignored = _git_ignored([leak.file for leak in leaks])
        for leak in leaks:
            leak.ignored = leak.file in ignored
        results.append((status, leaks, msg))
        if history and is_git_repo():
            results.append(_gitleaks(exe, "git", ROOT, "history", reports))
        if artifacts is not None and artifacts.is_dir():
            astage = tmpdir / "artifacts"
            astage.mkdir()
            _stage_artifacts(artifacts, astage)
            status, leaks, msg = _gitleaks(exe, "dir", astage, "artifacts", reports)
            for leak in leaks:
                leak.file = os.path.relpath(leak.file, astage) if os.path.isabs(leak.file) else leak.file
            results.append((status, leaks, msg))
    return results


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--history", action="store_true", help="also scan every blob in Git history")
    ap.add_argument("--artifacts", type=Path, help="also scan built release artifacts in this directory")
    ap.add_argument("--json-report", type=Path, help="write a redacted machine-readable result to this file")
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
    findings = check_tree(id_pats) + check_workflows() + check_compiled_constants(publishable_python_sources())
    incomplete: list[str] = []
    if args.history:
        if is_git_repo():
            findings += check_history(id_pats)
        else:
            incomplete.append("history scan requested but this is not a Git repository")
    if args.artifacts is not None:
        findings += check_artifacts(args.artifacts, id_pats)

    scans = run_gitleaks(args.history, args.artifacts)
    leaks = [leak for _, scan_leaks, _ in scans for leak in scan_leaks]
    for status, _, msg in scans:
        if status == "not-run":
            incomplete.append(msg)

    for f in findings:
        print(f"FINDING  {f.kind:45} {f.where}")
    for status, _, msg in scans:
        print(("GITLEAKS " if status != "not-run" else "GAP      ") + msg)
    for leak in leaks:
        where = "git-ignored, never published" if leak.ignored else "publishable"
        print(
            f"LEAK     scope={leak.scope} rule={leak.rule} file={leak.file} line={leak.line} "
            f"sha256-12={leak.fingerprint} ({where if leak.scope == 'workspace' else leak.scope})"
        )
    for gap in incomplete:
        if not any(gap == msg for _, _, msg in scans):
            print(f"GAP      {gap}")

    if findings or leaks:
        result = f"FAIL ({len(findings)} finding(s), {len(leaks)} gitleaks leak(s))"
        code = 1
    elif incomplete:
        result = "INCOMPLETE (a mandatory check did not run; this is not a pass)"
        code = 2
    else:
        scope = (
            "tree + compiled constants"
            + (" + history + commit metadata" if args.history else "")
            + (" + artifacts" if args.artifacts else "")
        )
        result = f"PASS ({scope}, workflows, gitleaks {'/'.join(s[2].split()[1].rstrip(':') for s in scans)})"
        code = 0
    print(f"RESULT   {result}")
    if args.json_report is not None:
        import json

        doc = {
            "format": "safe-disclosure-check/1",
            "result": result.split()[0],
            "exit_status": code,
            "findings": [{"kind": f.kind, "where": f.where} for f in findings],
            "gitleaks": [{"status": st, "message": m} for st, _, m in scans],
            "leaks": [leak.__dict__ for leak in leaks],
            "gaps": incomplete,
        }
        args.json_report.write_text(json.dumps(doc, indent=1) + "\n")
    return code


if __name__ == "__main__":
    sys.exit(main())
