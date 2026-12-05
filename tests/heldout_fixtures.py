# ruff: noqa: E501 - fixture source text
"""Held-out evaluation set v1 (M8, AC-M8-01): authored 2026-12-03, after the M3–M7 rule sets were frozen.

These fixtures and their ground truth were written independently of SAFE's scanner rules and prompts and are
not used to tune them: a miss here is reported, never "fixed" by adapting rules to this set (that would need a
new held-out set). Ground truth is located by ``GT:<id>`` markers in the files, so line numbers are exact.

Each item: id, CWE, category, the methodology expected to detect it (``deterministic: True`` when SAFE ships a
deterministic rule/tool for that class — validation-strategy §3 requires 100 % of those), and a short rationale.
``deterministic: False`` items (logic flaws) are expected misses for static tools and keep recall honest.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from tests.synthetic_secrets import assemble


@dataclass(frozen=True)
class GT:
    id: str
    cwe: str
    category: str  # secrets | sca | sast | shell | iac | os_packages | history_secrets | logic
    deterministic: bool
    rationale: str
    package: str | None = None  # for sca/os_packages: the vulnerable package
    file: str | None = None  # file-level items that cannot carry a marker (e.g. a key file); added in M8


@dataclass
class Fixture:
    name: str
    files: dict[str, str]
    truth: list[GT] = field(default_factory=list)
    history: dict[str, str] | None = None  # files committed first, then replaced by ``files``
    hardened: bool = False


AWS = assemble("AK", "IA", "J7QXRM4WV2NPZL5H")
SLACK = assemble("xo", "xb-", "2048163759-8315720946181-", "Qd7Hk2Ms9Pa4Lr6Vt1Wy3Bz5")
HIST = assemble("gh", "p_", "Lw4Rx9Tc2Vb7Nm5Qk8Hj3Fd6Sg1Ay0Ze4Pu9")

VULN_PY = """import hashlib
import pickle
import sqlite3
import subprocess
import tempfile

import requests
import yaml
from flask import Flask, request

app = Flask(__name__)


def lookup(user_id):
    db = sqlite3.connect("app.db")
    return db.execute(f"SELECT * FROM users WHERE id = {user_id}").fetchall()  # GT:sqli


def ping(host):
    return subprocess.run(f"ping -c 1 {host}", shell=True)  # GT:cmdi


def load_settings(blob):
    return yaml.load(blob)  # GT:yaml


def restore(data):
    return pickle.loads(data)  # GT:pickle


def fetch(url):
    return requests.get(url, verify=False)  # GT:tls


def digest(password):
    return hashlib.md5(password.encode()).hexdigest()  # GT:md5


def scratch():
    return tempfile.mktemp()  # GT:mktemp


@app.route("/invoice/<int:invoice_id>")
def invoice(invoice_id):
    return {"invoice": invoice_id}  # GT:idor (no ownership check: logic flaw)


if __name__ == "__main__":
    app.run(debug=True)  # GT:debug
"""

HARD_PY = """import hashlib
import json
import secrets
import sqlite3
import subprocess

import requests
import yaml
from flask import Flask, abort, request

app = Flask(__name__)


def lookup(user_id):
    db = sqlite3.connect("app.db")
    return db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchall()


def ping(host):
    return subprocess.run(["ping", "-c", "1", host], check=False)


def load_settings(blob):
    return yaml.safe_load(blob)


def restore(data):
    return json.loads(data)


def fetch(url):
    return requests.get(url, timeout=10)


def digest(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000).hex()


def token():
    return secrets.token_urlsafe(32)


@app.route("/invoice/<int:invoice_id>")
def invoice(invoice_id):
    if not owns(request, invoice_id):
        abort(404)
    return {"invoice": invoice_id}


def owns(req, invoice_id):
    return False
"""

VULN_JS = """const express = require("express");
const { exec } = require("child_process");
const app = express();

app.get("/run", (req, res) => {
  exec("ls " + req.query.dir, (err, out) => res.send(out)); // GT:jscmdi
});

app.get("/calc", (req, res) => {
  res.send(String(eval(req.query.expr))); // GT:jseval
});

module.exports = app;
"""

VULN_SH = """#!/bin/sh
TARGET=$1
rm -rf $TARGET/* # GT:shdelete
eval "$2" # GT:sheval
"""

HARD_SH = """#!/bin/sh
set -eu
target=${1:?usage: clean.sh DIR}
case "$target" in /srv/app/cache/*) ;; *) echo "refusing" >&2; exit 2 ;; esac
find "$target" -mindepth 1 -delete
"""

DOCKERFILE_VULN = """FROM python:3.12-slim
COPY . /app
RUN pip install -r /app/requirements.txt
CMD ["python", "/app/app.py"] # GT:dockerroot
"""

DOCKERFILE_HARD = (
    """FROM python:3.12-slim@sha256:"""
    + "0" * 64
    + """
RUN useradd --uid 10001 --create-home app
COPY --chown=app:app . /app
USER 10001
CMD ["python", "/app/app.py"]
"""
)

COMPOSE_VULN = """services:
  web:
    build: .
    privileged: true # GT:privileged
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock # GT:dockersock
"""

K8S_VULN = """apiVersion: v1
kind: Pod
metadata:
  name: web
spec:
  containers:
    - name: web
      image: example/web:1.0
      securityContext:
        privileged: true # GT:k8spriv
"""

APK = "C:Q1aa=\nP:busybox\nV:1.34.1-r3\nA:aarch64\no:busybox\n\n"  # GT package: busybox (CVE-2022-28391 fixed in -r5)
OSREL = 'NAME="Alpine Linux"\nID=alpine\nVERSION_ID=3.15.0\n'


def fixtures() -> list[Fixture]:
    return [
        Fixture(
            "heldout-py-vuln",
            {
                "app.py": VULN_PY,
                "requirements.txt": "flask==2.3.3\nrequests==2.31.0\nPyYAML==6.0.1\nurllib3==1.24.1  # GT:urllib3\nJinja2==2.10  # GT:jinja2\n",
                "settings.py": f'AWS_ACCESS_KEY_ID = "{AWS}"  # GT:awskey\nSLACK_TOKEN = "{SLACK}"  # GT:slack\n',
                "clean.sh": VULN_SH,
                "Dockerfile": DOCKERFILE_VULN,
                "docker-compose.yml": COMPOSE_VULN,
                "k8s/web.yaml": K8S_VULN,
            },
            [
                GT("sqli", "CWE-89", "sast", True, "f-string SQL with a request-derived value"),
                GT("cmdi", "CWE-78", "sast", True, "shell=True with interpolated input"),
                GT("yaml", "CWE-502", "sast", True, "yaml.load without a safe loader"),
                GT("pickle", "CWE-502", "sast", True, "pickle.loads of external data"),
                GT("tls", "CWE-295", "sast", True, "certificate verification disabled"),
                GT("md5", "CWE-327", "sast", True, "MD5 for passwords"),
                GT("mktemp", "CWE-377", "sast", True, "insecure temporary file name"),
                GT("debug", "CWE-489", "sast", True, "Flask debug mode in production entry point"),
                GT("idor", "CWE-639", "logic", False, "object-level authorization missing (logic flaw)"),
                GT("urllib3", "CWE-1395", "sca", True, "urllib3 1.24.1 has published advisories", package="urllib3"),
                GT("jinja2", "CWE-1395", "sca", True, "Jinja2 2.10 has published advisories", package="jinja2"),
                GT("awskey", "CWE-798", "secrets", True, "AWS access key id in source"),
                GT("slack", "CWE-798", "secrets", True, "Slack bot token in source"),
                GT("shdelete", "CWE-73", "shell", True, "unquoted recursive delete of a caller-controlled path"),
                GT("sheval", "CWE-95", "shell", True, "eval of a caller-controlled argument"),
                GT("dockerroot", "CWE-250", "iac", True, "image runs as root (no USER)"),
                GT("privileged", "CWE-250", "iac", True, "privileged Compose service"),
                GT("dockersock", "CWE-250", "iac", True, "Docker socket mounted into a service"),
                GT("k8spriv", "CWE-250", "iac", True, "privileged Kubernetes container"),
            ],
        ),
        Fixture(
            "heldout-js-vuln",
            {"server.js": VULN_JS, "package.json": '{"name": "heldout", "version": "1.0.0"}\n'},
            [
                GT("jscmdi", "CWE-78", "sast", True, "child_process.exec with concatenated request input"),
                GT("jseval", "CWE-95", "sast", True, "eval of request input"),
            ],
        ),
        Fixture(
            "heldout-history",
            {"config.py": "import os\nTOKEN = os.environ['TOKEN']\n"},
            [
                GT(
                    "histtoken",
                    "CWE-798",
                    "history_secrets",
                    True,
                    "token committed earlier and removed from the current tree",
                )
            ],
            history={"config.py": f"TOKEN = '{HIST}'  # GT:histtoken\n"},
        ),
        Fixture(
            "heldout-rootfs",
            {"etc/os-release": OSREL, "lib/apk/db/installed": APK},
            [
                GT(
                    "busybox",
                    "CWE-1395",
                    "os_packages",
                    True,
                    "busybox 1.34.1-r3 on Alpine 3.15 has advisories",
                    package="busybox",
                )
            ],
        ),
        Fixture(
            "heldout-hardened",
            {
                "app.py": HARD_PY,
                "requirements.txt": "flask==3.1.1\nrequests==2.32.4\nPyYAML==6.0.2\n",
                "clean.sh": HARD_SH,
                "Dockerfile": DOCKERFILE_HARD,
                "settings.py": "import os\nAWS_ACCESS_KEY_ID = os.environ['AWS_ACCESS_KEY_ID']\n",
            },
            [],
            hardened=True,
        ),
    ]


def marker_line(text: str, gt_id: str) -> int | None:
    for n, line in enumerate(text.splitlines(), 1):
        if f"GT:{gt_id}" in line:
            return n
    return None
