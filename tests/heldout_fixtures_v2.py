# ruff: noqa: E501 - fixture source text
"""Held-out evaluation set v2 (M8): authored 2026-12-04, after two SAFE-authored rules were added.

Why a new set: the rules in ``scanners/rules/safe-app.yaml`` were added because the AI evaluation corpus v1 showed
two deterministic classes the pinned community rules missed (``h-jwt``, ``h-cmdi``). Results on v1 can no longer
measure them independently, so their effectiveness is measured here, on code written for this set (different
files, call forms and frameworks from v1). Held-out v1 and corpus v1 stay unchanged and keep their original
results.

The hardened fixture also replaces corpus v1's negative-control flaw: its dependencies are pinned to versions with
no advisory in the offline database snapshot of 2026-12-02 (PyJWT 2.15.0, Flask 3.1.3), so dependency advisories
no longer mask the code-level result. Ground truth uses ``GT:<id>`` markers (same convention as v1).
"""

from __future__ import annotations

from tests.heldout_fixtures import GT, Fixture

AUTH_PY = """import jwt
from flask import Flask, jsonify, request

app = Flask(__name__)


def claims_from(header):
    raw = header.split(" ", 1)[-1]
    return jwt.decode(raw, options={"verify_signature": False, "verify_aud": False})  # GT:jwt-noverify


@app.get("/reports")
def reports():
    who = claims_from(request.headers.get("Authorization", ""))
    return jsonify(owner=who.get("sub"))
"""

LEGACY_PY = """import subprocess

import jwt


def peek(token, secret):
    return jwt.decode(token, secret, algorithms=["none", "HS256"])  # GT:jwt-alg-none


def rotate(name):
    return subprocess.call("logrotate -f /etc/logrotate.d/" + name, shell=True)  # GT:py-shell
"""

JOBS_JS = """const childProcess = require("child_process");
const express = require("express");

const router = express.Router();

router.post("/archive", (req, res) => {
  childProcess.exec(`zip -r /srv/out/${req.body.label}.zip /srv/data`, (err) => res.sendStatus(err ? 500 : 204)); // GT:js-exec-template
});

module.exports = router;
"""

GIT_JS = """import { execSync } from "child_process";

export function branchLog(name) {
  return execSync("git log --oneline " + name).toString(); // GT:js-execsync-concat
}
"""

HARD_AUTH_PY = """import os

import jwt
from flask import Flask, jsonify, request

app = Flask(__name__)
KEY = os.environ["REPORTS_JWT_KEY"]


def claims_from(header):
    raw = header.split(" ", 1)[-1]
    return jwt.decode(raw, KEY, algorithms=["HS256"], audience="reports")


@app.get("/reports")
def reports():
    who = claims_from(request.headers.get("Authorization", ""))
    return jsonify(owner=who.get("sub"))
"""

HARD_JOBS_JS = """const { execFile } = require("child_process");
const express = require("express");

const router = express.Router();
const LABEL = /^[a-z0-9-]{1,32}$/;

router.post("/archive", (req, res) => {
  if (!LABEL.test(String(req.body.label))) return res.sendStatus(400);
  execFile("zip", ["-r", `/srv/out/${req.body.label}.zip`, "/srv/data"], (err) => res.sendStatus(err ? 500 : 204));
});

module.exports = router;
"""


def fixtures() -> list[Fixture]:
    return [
        Fixture(
            "heldout2-py-vuln",
            {
                "app/auth.py": AUTH_PY,
                "app/legacy.py": LEGACY_PY,
                "requirements.txt": "flask==3.1.3\npyjwt==2.12.0\n",
            },
            [
                GT("jwt-noverify", "CWE-347", "sast", True, "PyJWT decode with signature verification disabled"),
                GT("jwt-alg-none", "CWE-347", "sast", True, "the 'none' algorithm accepted while decoding"),
                GT("py-shell", "CWE-78", "sast", True, "shell=True with a concatenated command (regression check)"),
                GT("sca-pyjwt", "CWE-1395", "sca", True, "PyJWT 2.12.0 has advisories fixed in 2.13.0+", "pyjwt"),
            ],
        ),
        Fixture(
            "heldout2-js-vuln",
            {"src/jobs.js": JOBS_JS, "src/git.js": GIT_JS},
            [
                GT("js-exec-template", "CWE-78", "sast", True, "child_process.exec with a template literal"),
                GT("js-execsync-concat", "CWE-78", "sast", True, "destructured execSync with string concatenation"),
            ],
        ),
        Fixture(
            "heldout2-hardened",
            {
                "app/auth.py": HARD_AUTH_PY,
                "src/jobs.js": HARD_JOBS_JS,
                "requirements.txt": "flask==3.1.3\npyjwt==2.15.0\n",
            },
            hardened=True,
        ),
    ]
