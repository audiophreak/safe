"""Public-release disclosure checker (PUB-02; threat-model abuse case 10)."""

from __future__ import annotations

import importlib.util
import io
import sys
import zipfile
from pathlib import Path
from types import ModuleType

import pytest

from tests.synthetic_secrets import assemble

TOOL = Path(__file__).resolve().parent.parent / "tools" / "public_release_check.py"


@pytest.fixture(scope="module")
def prc() -> ModuleType:
    spec = importlib.util.spec_from_file_location("public_release_check", TOOL)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["public_release_check"] = mod  # dataclasses need the module registered
    spec.loader.exec_module(mod)
    return mod


def kinds(findings: list[object]) -> set[str]:
    return {f.kind for f in findings}  # type: ignore[attr-defined]


def test_planted_identifiers_and_secrets(prc: ModuleType) -> None:
    home = "/Users/" + "alice" + "/Projects/app"
    token = assemble("ghp_", "x" * 36)
    safe_token = assemble("safes_", "y" * 43)
    mail = "alice" + "@" + "gmail.com"
    text = f"path {home}\ntoken {token}\nsession {safe_token}\ncontact {mail}\nok /Users/example/x user@example.com\n"
    found = kinds(prc.scan_text("doc.md", text, prc.identifier_patterns({"hostname": "alices-mbp"})))
    assert {
        "home-directory-path",
        "secret-pattern:github-token",
        "secret-pattern:safe-minted-token",
        "email-address",
    } <= found
    assert not kinds(prc.scan_text("ok.md", "see /Users/example and test@example.invalid\n", []))


def test_local_identifier_classes(prc: ModuleType) -> None:
    pats = prc.identifier_patterns({"hostname": "Workstation-7", "username": "jdoe"})
    found = kinds(prc.scan_text("x.txt", "built on workstation-7 by jdoe\n", pats))
    assert found == {"local-identifier:hostname", "local-identifier:username"}


@pytest.mark.parametrize(
    "name",
    [
        "state.db",
        "state.db-wal",
        "x/state.db-shm",
        "run/service.json",
        "cli-token",
        "logs/service.log",
        "logs/runner-asm_abc123-e1.log",
        "evidence/x.json",
        ".env",
        ".env.local",
        "id.pem",
        ".coverage",
        "snapshot-manifest.json",
        ".venv/lib/x.py",
        "SecurityAssessments/a/b",
    ],
)
def test_forbidden_runtime_artifacts(prc: ModuleType, name: str) -> None:
    assert prc.forbidden_name(name)


@pytest.mark.parametrize(
    "name", ["src/safe_framework/store/db.py", ".env.example", "docs/local-api.md", "tests/test_store.py"]
)
def test_allowed_names(prc: ModuleType, name: str) -> None:
    assert not prc.forbidden_name(name)


def test_lockfile_absolute_paths(prc: ModuleType) -> None:
    bad = 'source = { editable = "/opt/build/project" }\n'
    assert "absolute-local-path-in-packaging-metadata" in kinds(prc.scan_text("uv.lock", bad, []))
    assert not kinds(prc.scan_text("uv.lock", 'source = { editable = "." }\n', []))


def test_artifact_scanning(prc: ModuleType, tmp_path: Path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("pkg/__init__.py", "x = 1\n")
        z.writestr("pkg/leak.txt", "/Users/" + "bob" + "/secret\n")
        z.writestr("pkg/state.db", "")
    (tmp_path / "pkg-0.1-py3-none-any.whl").write_bytes(buf.getvalue())
    found = kinds(prc.check_artifacts(tmp_path, []))
    assert {"home-directory-path", "forbidden-file"} <= found
    assert kinds(prc.check_artifacts(tmp_path / "missing", [])) == {"artifact-directory-missing"}


def test_generic_hostnames_are_not_identifiers(prc: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(prc.socket, "gethostname", lambda: "Mac.local")
    assert "hostname" not in prc.local_identifiers()
    monkeypatch.setattr(prc.socket, "gethostname", lambda: "alices-workstation.local")
    assert prc.local_identifiers()["hostname"] == "alices-workstation"


# --- Negative regressions: the generic-hostname exception must not weaken other detection ------------
# Every sensitive string below is assembled at run time so this file itself stays clean.


@pytest.fixture
def generic_host(prc: ModuleType, monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    """Simulate a machine whose own hostname is the generic "Mac" and a known local user."""
    monkeypatch.setattr(prc.socket, "gethostname", lambda: "Mac")
    monkeypatch.setattr(prc.getpass, "getuser", lambda: "jdoe" + "42")
    ids = prc.local_identifiers()
    assert "hostname" not in ids
    return ids


def test_generic_host_still_detects_personal_paths(prc: ModuleType, generic_host: dict[str, str]) -> None:
    pats = prc.identifier_patterns(generic_host)
    for path in ("/Users/" + "jdoe42" + "/Projects/app", "/home/" + "carol" + "/src", "/Users/" + "Mac" + "/x"):
        assert "home-directory-path" in kinds(prc.scan_text("d.md", f"see {path}\n", pats)), path
    # the generic word itself in prose is not a finding
    assert not kinds(prc.scan_text("d.md", "Runs on a Mac or a MacBook Pro.\n", pats))


def test_generic_host_still_detects_private_hostnames(prc: ModuleType, generic_host: dict[str, str]) -> None:
    pats = prc.identifier_patterns(generic_host)
    for host in ("carols-studio" + ".local", "build-07" + ".internal", "nas" + ".home.arpa", "db1" + ".corp"):
        assert "private-hostname" in kinds(prc.scan_text("d.md", f"ssh {host}\n", pats)), host
    for ok in ("Mac.local", "threading.local()", ".env.local", "config.local.*", "app.localhost"):
        assert "private-hostname" not in kinds(prc.scan_text("d.md", f"{ok}\n", pats)), ok
    # A non-generic machine name is still a local identifier.
    real = prc.identifier_patterns({"hostname": "carols-" + "studio"})
    assert "local-identifier:hostname" in kinds(prc.scan_text("d.md", "built on Carols-Studio\n", real))


def test_generic_host_still_detects_private_app_identifiers(prc: ModuleType, tmp_path: Path) -> None:
    deny = tmp_path / "deny.txt"
    deny.write_text("# private\nprivate-app: Orchid " + "Ledger\naccount: acct-" + "778899\nnobody\n")
    pats, msg = prc.load_denylist(deny)
    assert "3 term(s)" in msg
    found = kinds(prc.scan_text("d.md", "the orchid-ledger app; ORCHID_LEDGER; acct-778899; nobody\n", pats))
    assert found == {"private-term:private-app", "private-term:account", "private-term:term"}
    assert not kinds(prc.scan_text("d.md", "orchidledgers and nobodyelse\n", pats))


def test_denylist_missing_default_is_not_an_error_but_explicit_is(
    prc: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(prc.DENYLIST_ENV, raising=False)
    monkeypatch.setattr(prc, "DEFAULT_DENYLIST", tmp_path / "absent.txt")
    assert prc.load_denylist() == ([], "no private denylist configured")
    monkeypatch.setenv(prc.DENYLIST_ENV, str(tmp_path / "absent.txt"))
    with pytest.raises(FileNotFoundError):
        prc.load_denylist()


def test_generic_host_still_detects_credentials_and_tokens(prc: ModuleType, generic_host: dict[str, str]) -> None:
    pats = prc.identifier_patterns(generic_host)
    samples = {
        "secret-pattern:github-token": assemble("ghp_", "a" * 36),
        "secret-pattern:anthropic-key": assemble("sk-", "ant-", "b" * 30),
        "secret-pattern:aws-access-key": assemble("AKIA", "C" * 16),
        "secret-pattern:safe-minted-token": assemble("safec_", "d" * 43),
        "secret-pattern:private-key": assemble("-----BEGIN ", "OPENSSH PRIVATE KEY-----"),
        "secret-pattern:generic-secret-assignment": assemble("password = '", "e" * 20, "'"),
    }
    for kind, value in samples.items():
        assert kind in kinds(prc.scan_text("c.py", f"x {value}\n", pats)), kind


def test_generic_host_still_detects_account_information(prc: ModuleType, generic_host: dict[str, str]) -> None:
    ids = dict(generic_host, **{"git-email": "jdoe" + "@" + "mail.example-isp.net", "git-name": "Jane " + "Doe"})
    pats = prc.identifier_patterns(ids)
    mail = "jdoe" + "@" + "mail.example-isp.net"
    found = kinds(prc.scan_text("a.md", f"by Jane Doe <{mail}>, user jdoe42\n", pats))
    assert {
        "email-address",
        "local-identifier:git-email",
        "local-identifier:git-name",
        "local-identifier:username",
    } <= found


@pytest.mark.parametrize(
    "name",
    [
        "state.db",
        "run/service.lock",
        "launch-token",
        "backups/state-20261201.db",
        "x/asm_" + "a1b2c3/evidence/finding.json",
        "asm_" + "a1b2c3/snapshot/src/app.py",
        "asm_" + "a1b2c3/quarantine/blob",
        "SecurityAssessments/planning/notes.md",
        "reports-private/r.html",
        "Library/Application Support/SAFE/config.toml",
    ],
)
def test_generic_host_still_flags_runtime_artifacts_and_evidence(
    prc: ModuleType, generic_host: dict[str, str], name: str
) -> None:
    assert prc.forbidden_name(name)


def test_evidence_in_built_artifact_is_flagged(prc: ModuleType, generic_host: dict[str, str], tmp_path: Path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("pkg/asm_" + "zz9/evidence/e.json", "{}")
        z.writestr("pkg/notes.txt", "host carols-studio" + ".local\n")
    (tmp_path / "pkg-0.1-py3-none-any.whl").write_bytes(buf.getvalue())
    found = kinds(prc.check_artifacts(tmp_path, prc.identifier_patterns(generic_host)))
    assert {"forbidden-file", "private-hostname"} <= found


def test_version_pins_are_not_emails_but_addresses_are(prc: ModuleType) -> None:
    assert not kinds(prc.scan_text("d.md", "pin catalog@1.0 or example-app@v1.2.0 or pkg@2.14.3\n", []))
    for addr in ("jane" + "@" + "mail.example-isp.net", "ops" + "@" + "corp.co.uk", "a.b" + "@" + "x.io"):
        assert "email-address" in kinds(prc.scan_text("d.md", f"contact {addr}\n", [])), addr


# --- M7: owner-reported gitleaks failure (constant-folded fixture in git-ignored bytecode) ---------------------


def _random_token(seed: int) -> str:
    import random

    r = random.Random(seed)
    alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    return assemble("gh", "p_", "".join(r.choice(alnum) for _ in range(36)))


def test_compiled_constants_reveal_folded_split_literals(prc: ModuleType) -> None:
    folded = 'GH = "gh" + "p_" + "a" * 36\n'
    assert kinds(prc.check_compiled_constants([("x.py", folded)])) == {
        "secret-pattern-in-compiled-constant:github-token"
    }
    # the source text alone does not show it: this is why the source scan reported zero findings
    assert not kinds(prc.scan_text("x.py", folded, []))
    runtime = 'from t import assemble\nGH = assemble("gh", "p_", "a" * 36)\n'
    assert not prc.check_compiled_constants([("y.py", runtime)])
    nested = 'def f():\n    return {"k": "-----BEGIN " + "RSA PRIVATE KEY-----"}\n'
    assert kinds(prc.check_compiled_constants([("z.py", nested)])) == {
        "secret-pattern-in-compiled-constant:private-key"
    }


def test_repository_has_no_secret_shaped_compiled_constants(prc: ModuleType) -> None:
    """Regression for the owner-reported M6 failure: no publishable Python file compiles to a token-shaped
    constant, so __pycache__ written by a normal pytest run cannot trip gitleaks."""
    assert prc.check_compiled_constants(prc.publishable_python_sources()) == []


@pytest.fixture
def synthetic_repo(prc: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    import subprocess

    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / ".gitignore").write_text("cache/\n")
    (repo / "README.md").write_text("synthetic\n")
    monkeypatch.setattr(prc, "ROOT", repo)
    return repo


needs_gitleaks = pytest.mark.skipif(
    __import__("shutil").which("gitleaks") is None, reason="gitleaks not installed (disclosure scopes NOT validated)"
)


@needs_gitleaks
def test_gitleaks_scopes_classify_ignored_and_publishable_leaks(prc: ModuleType, synthetic_repo: Path) -> None:
    (synthetic_repo / "cache").mkdir()
    (synthetic_repo / "cache" / "blob.txt").write_text(f"x = '{_random_token(1)}'\n")
    results = {msg.split()[1].rstrip(":"): (status, leaks) for status, leaks, msg in prc.run_gitleaks(False)}
    assert results["tree"][0] == "clean"  # the ignored file is not publishable
    status, leaks = results["workspace"]
    assert status == "leaks"  # ... but the workspace scan still reports it (fail closed, not suppressed)
    assert [(lk.file, lk.ignored, lk.rule) for lk in leaks] == [("cache/blob.txt", True, "github-pat")]
    assert len(leaks[0].fingerprint) == 12 and _random_token(1) not in repr(leaks)

    (synthetic_repo / "notes.txt").write_text(f"token={_random_token(2)}\n")  # untracked, not ignored
    results = {msg.split()[1].rstrip(":"): (status, leaks) for status, leaks, msg in prc.run_gitleaks(False)}
    assert results["tree"][0] == "leaks"
    assert [lk.file for lk in results["tree"][1]] == ["tree/notes.txt"]
    assert {lk.ignored for lk in results["workspace"][1] if lk.file == "notes.txt"} == {False}


@needs_gitleaks
def test_gitleaks_scans_compiled_constants_and_artifacts(prc: ModuleType, synthetic_repo: Path, tmp_path: Path) -> None:
    token = _random_token(3)
    split = f'T = "{token[:2]}" + "{token[2:4]}" + "{token[4:]}"\n'
    (synthetic_repo / "fixture.py").write_text(split)
    results = {msg.split()[1].rstrip(":"): (status, leaks) for status, leaks, msg in prc.run_gitleaks(False)}
    assert [lk.file for lk in results["tree"][1]] == ["compiled-constants/fixture.py.txt"]
    (synthetic_repo / "fixture.py").unlink()

    arts = tmp_path / "dist"
    arts.mkdir()
    with zipfile.ZipFile(arts / "pkg-1.0-py3-none-any.whl", "w") as z:
        z.writestr("pkg/data.txt", f"k={_random_token(4)}\n")
        z.writestr("../escape.txt", f"k={_random_token(5)}\n")  # hostile member name: never written outside
    results = {msg.split()[1].rstrip(":"): (status, leaks) for status, leaks, msg in prc.run_gitleaks(False, arts)}
    assert [lk.file for lk in results["artifacts"][1]] == ["pkg-1.0-py3-none-any.whl/pkg/data.txt"]
    assert not (tmp_path / "escape.txt").exists()


def test_generic_ci_account_is_not_a_personal_identifier(prc: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    """Hosted CI regression: the GitHub runner account "runner" is a common word in SAFE's code."""
    monkeypatch.setattr(prc.getpass, "getuser", lambda: "runner")
    assert "username" not in prc.local_identifiers()
    monkeypatch.setattr(prc.getpass, "getuser", lambda: "jdoe42")
    assert prc.local_identifiers().get("username") == "jdoe42"
    # a real home path of the generic account is still reported by the path check
    assert kinds(prc.scan_text("x.md", "see " + "/Users/" + "runnerx/app\n", [])) == {"home-directory-path"}


def test_commit_identities_allow_only_exact_service_addresses(prc: ModuleType) -> None:
    at = "@"  # addresses are assembled so this file's own content stays free of them
    service = f"noreply{at}github.com"
    assert prc.public_commit_email(service)  # GitHub's committer on web/API merges
    assert prc.public_commit_email("12345+someone@users.noreply.github.com")
    assert prc.public_commit_email("dev@example.com")
    assert not prc.public_commit_email(f"someone{at}github.com")  # only the exact service address, not the domain
    assert not prc.public_commit_email(f"person{at}mail.provider-of-mail.net")
    # File content is unchanged: the service address is still an e-mail finding there.
    assert "email-address" in kinds(prc.scan_text("notes.md", f"contact {service}\n", []))
