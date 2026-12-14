"""Unit tests of the SAFE 1.2.0 improvement cycle (R7 v1 findings T3 and T7): IaC resource identity, Bandit
import-notice folding, and the remediation-verification identity rules (dependency advisories by package, IaC
resources, partial dependency scans). None of these may ever turn an unfixed weakness into ``fixed_verified``."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path

from safe_framework.engine import controller
from safe_framework.engine.controller import Engine
from safe_framework.governance import store as gov
from safe_framework.scanners.adapters import RawFinding, fold_import_notices
from safe_framework.scanners.iac_resource import resource_inventory, resource_key
from safe_framework.store.db import write_tx
from tests.m7_fixtures import seed

OWNER = gov.OwnerActor("cli")

TF = """resource "aws_s3_bucket" "logs" {
  bucket = "logs"
}

resource "aws_lb_listener" "web" {
  port     = 80
  protocol = "HTTP" # here
  default_action {
    type = "forward"
  }
}
"""

K8S = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: shop
spec:
  template:
    spec:
      securityContext:
        runAsUser: 0
      containers:
        - name: api
          image: example.invalid/api:1
          securityContext:
            privileged: true
        - image: example.invalid/side:1
          name: side
---
apiVersion: v1
kind: Service
metadata:
  name: shop
"""

COMPOSE = """services:
  api:
    image: example.invalid/api:1
    privileged: true
  worker:
    image: example.invalid/worker:1
"""

DOCKERFILE = """FROM python:3.12-slim AS build
RUN pip install build
FROM gcr.io/distroless/python3
COPY --from=build /app /app
"""


def test_resource_keys_are_line_independent_and_scoped() -> None:
    assert resource_key("infra/main.tf", TF, 7) == "resource.aws_lb_listener.web"
    assert resource_key("infra/main.tf", "\n\n\n" + TF, 10) == "resource.aws_lb_listener.web"  # moved down
    assert resource_key("infra/main.tf", TF, 2) == "resource.aws_s3_bucket.logs"
    assert resource_key("infra/main.tf", TF, 4) is None  # between blocks
    assert resource_key("k8s/app.yaml", K8S, 9) == "Deployment/shop"
    assert resource_key("k8s/app.yaml", K8S, 14) == "Deployment/shop/container:api"
    assert resource_key("k8s/app.yaml", K8S, 15) == "Deployment/shop/container:side"  # "- image:" first
    assert resource_key("k8s/app.yaml", K8S, 21) == "Service/shop"
    assert resource_key("docker-compose.yml", COMPOSE, 4) == "service:api"
    assert resource_key("docker-compose.yml", COMPOSE, 6) == "service:worker"
    assert resource_key("Dockerfile", DOCKERFILE, 2) == "stage:build"
    assert resource_key("Dockerfile", DOCKERFILE, 4) == "stage:1"
    assert resource_key("app/main.py", "x = 1\n", 1) is None  # not IaC
    assert resource_key("infra/main.tf", TF, 99) is None and resource_key("infra/main.tf", TF, None) is None
    assert resource_inventory("infra/main.tf", TF) == ["resource.aws_lb_listener.web", "resource.aws_s3_bucket.logs"]
    assert "Deployment/shop/container:side" in resource_inventory("k8s/app.yaml", K8S)


def _bandit(rule: str, line: int, cwe: str, path: str = "app/worker.py") -> RawFinding:
    return RawFinding(
        tool="bandit", rule=rule, discipline="sast", kind="scanner_observation", title=rule, severity="low",
        path=path, start_line=line, end_line=line, cwe_claimed=(cwe,), detail={}, raw={},
    )  # fmt: skip


def test_import_notices_fold_only_into_a_same_file_same_cwe_call() -> None:
    findings = [
        _bandit("B404", 3, "CWE-78"),
        _bandit("B602", 20, "CWE-78"),
        _bandit("B403", 4, "CWE-502"),  # no pickle call in this file: kept
        _bandit("B404", 2, "CWE-78", path="app/other.py"),  # call is in another file: kept
    ]
    out, folded = fold_import_notices(findings)
    assert folded == 1
    assert [(f.rule, f.path) for f in out] == [
        ("B602", "app/worker.py"),
        ("B403", "app/worker.py"),
        ("B404", "app/other.py"),
    ]
    assert out[0].detail["import_notices"] == ["B404 at line 3"]
    assert fold_import_notices([_bandit("B404", 3, "CWE-78")]) == ([_bandit("B404", 3, "CWE-78")], 0)


# ------------------------------------------------------------------------------------------ remediation identity


def _assessment(engine: Engine, tmp_path: Path, n: int) -> str:
    if n == 0:
        return str(seed(engine, tmp_path, snapshot="0" * 64, findings=())["aid"])
    row, _ = controller.create_assessment(engine, "webshop", "standard", simulate=True, idempotency_key=f"cycle-{n}")
    return str(
        seed(
            engine,
            tmp_path,
            aid=str(row["id"]),
            snapshot=str(n) * 64,
            findings=(),
            created_at=f"2026-12-{10 + n:02d}T10:00:00Z",
        )["aid"]
    )


def _run(conn: sqlite3.Connection, aid: str, adapter: str, outcome: str, coverage: dict[str, object]) -> str:
    rid = f"run_{adapter}_{aid[-10:]}"
    with write_tx(conn):
        conn.execute(
            "INSERT INTO scanner_runs(id, assessment_id, run_epoch, adapter_id, tool_id, tool_version, tool_sha256,"
            " inputs_json, outcome, reason, coverage_json, evidence_ids_json, created_at)"
            " VALUES (?,?,1,?,?,'1','ab','{}',?,'ok',?,'[]','2026-12-31T00:00:00Z')",
            (rid, aid, adapter, adapter, outcome, json.dumps(coverage)),
        )
    return rid


def _finding(
    conn: sqlite3.Connection,
    aid: str,
    run: str,
    discipline: str,
    ident: str,
    path: str,
    rule: str,
    detail: dict[str, str],
) -> str:
    fp = hashlib.sha256(f"{ident}|{aid}".encode()).hexdigest()
    with write_tx(conn):
        conn.execute(
            "INSERT INTO findings(id, assessment_id, fingerprint, kind, discipline, title, severity, path, start_line,"
            " end_line, cwe_claimed_json, cwe_json, cwe_status, cve_json, cvss_json, detail_json, first_seen_run,"
            " created_at) VALUES (?,?,?,'suspected_vulnerability',?,?,'high',?,1,1,'[]','[]','none','[]',NULL,?,?,"
            "'2026-12-31T00:00:00Z')",
            (f"fnd_{fp[:30]}", aid, fp, discipline, ident, path, json.dumps(detail), run),
        )
        conn.execute(
            "INSERT INTO finding_observations(finding_id, scanner_run_id, tool_rule, observation_sha256, raw_json,"
            " evidence_id) VALUES (?,?,?,?,'{}',NULL)",
            (f"fnd_{fp[:30]}", run, rule, fp),
        )
    return f"static:{fp}"


def _claim(conn: sqlite3.Connection, aid: str, ref: str) -> str:
    gov.set_disposition(conn, OWNER, aid, ref, "fix_claimed", "fixed in the next version")
    return next(r["id"] for r in gov.list_remediation(conn, assessment_id=aid) if r["finding_ref"] == ref)


FRESH = {"db_age_days": 1, "sources": ["requirements.txt"]}


def test_dependency_fix_is_judged_by_package_and_advisory(engine: Engine, tmp_path: Path) -> None:
    origin, bumped, clean = (_assessment(engine, tmp_path, n) for n in range(3))
    conn = engine.conn()
    try:
        run = _run(conn, origin, "osv-scanner", "succeeded_findings", FRESH)
        ref = _finding(conn, origin, run, "sca", "flask-1.0-A", "requirements.txt", "osv-scanner:GHSA-aaaa",
                       {"package": "flask", "version": "1.0"})  # fmt: skip
        rec = _claim(conn, origin, ref)
        run = _run(conn, bumped, "osv-scanner", "succeeded_findings", FRESH)
        _finding(conn, bumped, run, "sca", "flask-2.0-A", "requirements.txt", "osv-scanner:GHSA-aaaa",
                 {"package": "Flask", "version": "2.0"})  # fmt: skip
        r = gov.verify_remediation(conn, OWNER, rec, bumped)
        assert r["result"] == "still_present" and "still affects" in r["basis"]["reason"]
        _run(conn, clean, "osv-scanner", "succeeded_clean", FRESH)
        assert gov.verify_remediation(conn, OWNER, rec, clean)["result"] == "fixed_verified"
    finally:
        conn.close()


def test_partial_dependency_scan_counts_only_when_unrelated_and_fresh(engine: Engine, tmp_path: Path) -> None:
    origin, ok, stale, other = (_assessment(engine, tmp_path, n) for n in range(4))
    conn = engine.conn()
    try:
        run = _run(conn, origin, "osv-scanner", "succeeded_findings", FRESH)
        ref = _finding(conn, origin, run, "sca", "yaml-5", "requirements.txt", "osv-scanner:GHSA-bbbb",
                       {"package": "pyyaml", "version": "5.1"})  # fmt: skip
        rec = _claim(conn, origin, ref)
        partial = {"unmatched_manifests": ["Gemfile.lock"], **FRESH}
        _run(conn, stale, "osv-scanner", "partial", {**partial, "db_age_days": 30})
        assert gov.verify_remediation(conn, OWNER, rec, stale)["result"] == "inconclusive"  # stale database
        _run(conn, other, "osv-scanner", "partial", {**partial, "sources": ["web/package-lock.json"]})
        assert gov.verify_remediation(conn, OWNER, rec, other)["result"] == "inconclusive"  # manifest not scanned
        _run(conn, ok, "osv-scanner", "partial", partial)
        assert gov.verify_remediation(conn, OWNER, rec, ok)["result"] == "fixed_verified"
    finally:
        conn.close()


def test_iac_fix_on_one_resource_is_not_hidden_by_another_but_a_rename_is_never_verified(
    engine: Engine, tmp_path: Path
) -> None:
    origin, other_resource, renamed = (_assessment(engine, tmp_path, n) for n in range(3))
    rule = "semgrep-iac:safe.terraform.lb-listener-plaintext"
    conn = engine.conn()
    try:
        run = _run(conn, origin, "semgrep-iac", "succeeded_findings", {})
        ref = _finding(conn, origin, run, "iac_config", "web", "infra/main.tf", rule,
                       {"resource": "resource.aws_lb_listener.web"})  # fmt: skip
        rec = _claim(conn, origin, ref)
        inv = {"iac_resources": {"infra/main.tf": ["resource.aws_lb_listener.admin", "resource.aws_lb_listener.web"]}}
        run = _run(conn, other_resource, "semgrep-iac", "succeeded_findings", inv)
        _finding(conn, other_resource, run, "iac_config", "admin", "infra/main.tf", rule,
                 {"resource": "resource.aws_lb_listener.admin"})  # fmt: skip
        assert gov.verify_remediation(conn, OWNER, rec, other_resource)["result"] == "fixed_verified"
        inv = {"iac_resources": {"infra/main.tf": ["resource.aws_lb_listener.web2"]}}
        run = _run(conn, renamed, "semgrep-iac", "succeeded_findings", inv)
        _finding(conn, renamed, run, "iac_config", "web2", "infra/main.tf", rule,
                 {"resource": "resource.aws_lb_listener.web2"})  # fmt: skip
        r = gov.verify_remediation(conn, OWNER, rec, renamed)
        assert r["result"] == "inconclusive" and r["basis"]["same_rule_findings"]
    finally:
        conn.close()
