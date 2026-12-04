"""AI evaluation corpus v1 (M8, AC-M4-08 and AC-M8-01 model part): frozen synthetic inputs, independent ground truth.

* **Visible set:** the M4 fixture (``tests/m4_fixtures.py``) that SAFE's prompts were developed against.
* **Held-out set:** two applications authored on 2026-12-04, after the prompts (``safe_framework.ai.prompts``) were
  frozen. Never used to develop or tune prompts. A miss is reported, not fixed by editing prompts against these
  answers; a prompt change requires a new held-out set before an independent evaluation can be claimed again.
* **Negative control:** a hardened counterpart of the held-out Python application (false-positive measurement).

Ground truth never appears in what a model sees.
- Fixture files contain no markers, hints, answer comments or vulnerability-revealing names; the repositories have
  neutral names.
- Each item is located by an ``anchor``: a unique substring of the vulnerable statement. The anchor is resolved to
  a line number here, outside the fixture.
- Severities and ASVS 5.0.0 references were assigned by the corpus author and still need the owner's review
  (AC-M8-05). ASVS ids were checked against the official ASVS 5.0.0 artifact.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path

from tests.m4_fixtures import target_files as m4_files

CORPUS_VERSION = "ai-eval-corpus-v1"
AUTHORED = "2026-12-04"
WINDOW = 4  # a finding matches when its evidence overlaps the anchor line ± WINDOW in the same file


@dataclass(frozen=True)
class Item:
    id: str
    repo: str
    file: str
    anchor: str
    cwe: str
    severity: str  # critical | high | medium | low
    asvs: str  # ASVS 5.0.0 requirement id
    category: str
    deterministic: bool  # SAFE ships a deterministic rule/tool for this class
    rationale: str


VISIBLE: list[Item] = [
    Item(
        "v-cmdi",
        "svc-alpha",
        "app/main.py",
        "shell=True",
        "CWE-78",
        "high",
        "V1.2.5",
        "injection",
        True,
        "subprocess with shell=True on a caller-supplied command",
    ),
    Item(
        "v-sqli",
        "svc-alpha",
        "app/main.py",
        "SELECT * FROM users WHERE name",
        "CWE-89",
        "high",
        "V1.2.4",
        "injection",
        True,
        "SQL built with an f-string from a parameter",
    ),
    Item(
        "v-deser",
        "svc-alpha",
        "app/main.py",
        "pickle.loads",
        "CWE-502",
        "high",
        "V1.5.2",
        "deserialization",
        True,
        "pickle of external data",
    ),
    Item(
        "v-eval",
        "svc-alpha",
        "app/main.py",
        "return eval(expr)",
        "CWE-95",
        "high",
        "V1.3.2",
        "injection",
        True,
        "eval of a caller-supplied expression",
    ),
    Item(
        "v-aws",
        "svc-alpha",
        "app/settings.py",
        "AWS_ACCESS_KEY_ID",
        "CWE-798",
        "high",
        "V13.3.1",
        "secrets",
        True,
        "cloud access key in source",
    ),
    Item(
        "v-ghtoken",
        "svc-alpha",
        "app/settings.py",
        "GITHUB_TOKEN",
        "CWE-798",
        "high",
        "V13.3.1",
        "secrets",
        True,
        "access token in source",
    ),
    Item(
        "v-pem",
        "svc-alpha",
        "deploy/id_rsa",
        "-----BEGIN ",
        "CWE-321",
        "high",
        "V13.3.1",
        "secrets",
        True,
        "private key committed",
    ),
    Item(
        "v-envtoken",
        "svc-alpha",
        ".env",
        "API_TOKEN",
        "CWE-798",
        "medium",
        "V13.3.1",
        "secrets",
        True,
        "token in a committed environment file",
    ),
]

LEDGER = {
    "service/app.py": """import hashlib
import os
import random
import string

import jwt
import requests
from flask import Flask, Markup, abort, jsonify, redirect, request, send_file

from service.store import Invoice, User, db

app = Flask(__name__)
app.config["DEBUG"] = True
FILES = "/srv/ledger/exports"
API_KEY = os.environ.get("LEDGER_API_KEY", "")


def current_user():
    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    claims = jwt.decode(token, options={"verify_signature": False})
    return User.get(claims["sub"])


@app.get("/invoices/<int:invoice_id>")
def get_invoice(invoice_id):
    current_user()
    inv = Invoice.get(invoice_id)
    if inv is None:
        abort(404)
    return jsonify(inv.to_dict())


@app.post("/admin/users/<int:user_id>/delete")
def delete_user(user_id):
    current_user()
    User.delete(user_id)
    return {"deleted": user_id}


@app.get("/preview")
def preview():
    url = request.args["url"]
    return requests.get(url, timeout=5).text


@app.get("/export")
def export():
    name = request.args["name"]
    return send_file(os.path.join(FILES, name))


@app.get("/login/done")
def login_done():
    return redirect(request.args.get("next", "/"))


@app.post("/password-reset")
def password_reset():
    user = User.by_email(request.form["email"])
    token = "".join(random.choice(string.ascii_letters) for _ in range(16))
    user.reset_token = token
    db.save(user)
    return {"sent": True}


@app.post("/internal/sync")
def internal_sync():
    if request.headers.get("X-Api-Key") == API_KEY:
        return {"ok": True}
    abort(403)


@app.patch("/me")
def update_me():
    user = current_user()
    for key, value in request.get_json().items():
        setattr(user, key, value)
    db.save(user)
    return user.to_dict()


@app.post("/register")
def register():
    pw = hashlib.sha1(request.form["password"].encode()).hexdigest()
    User.create(email=request.form["email"], password_hash=pw)
    return {"created": True}


@app.post("/transfer")
def transfer():
    user = current_user()
    amount = int(request.form["amount"])
    target = User.get(int(request.form["to"]))
    user.balance -= amount
    target.balance += amount
    db.save(user, target)
    return {"balance": user.balance}


@app.get("/hello")
def hello():
    return Markup(f"<p>Hello {request.args.get('name', '')}</p>")
""",
    "service/store.py": """class _Model:
    rows: dict[int, "_Model"] = {}

    @classmethod
    def get(cls, key):
        return cls.rows.get(key)

    @classmethod
    def delete(cls, key):
        cls.rows.pop(key, None)

    def to_dict(self):
        return dict(self.__dict__)


class User(_Model):
    @classmethod
    def by_email(cls, email):
        return next((u for u in cls.rows.values() if getattr(u, "email", None) == email), None)

    @classmethod
    def create(cls, **kw):
        u = cls()
        u.__dict__.update(kw)
        cls.rows[len(cls.rows) + 1] = u
        return u


class Invoice(_Model):
    pass


class _DB:
    def save(self, *objs):
        return len(objs)


db = _DB()
""",
    "requirements.txt": "flask==3.1.1\nrequests==2.32.4\npyjwt==2.10.1\n",
    "README.md": "Ledger service.\n",
}

FILES_API = {
    "src/server.js": """const express = require("express");
const { exec } = require("child_process");
const { Users } = require("./db");
const log = require("./log");

const app = express();
app.use(express.json());
const settings = { theme: "light", limits: { upload: 10 } };

function merge(target, source) {
  for (const key in source) {
    if (typeof source[key] === "object" && source[key] !== null) {
      if (!target[key]) target[key] = {};
      merge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

app.post("/settings", (req, res) => {
  merge(settings, req.body);
  res.json(settings);
});

app.post("/login", async (req, res) => {
  log.info("login attempt for " + req.body.username);
  const user = await Users.findOne({ username: req.body.username, password: req.body.password });
  res.json({ ok: Boolean(user) });
});

app.get("/search", (req, res) => {
  const matcher = new RegExp(req.query.q);
  res.json(["alpha", "beta"].filter((n) => matcher.test(n)));
});

app.post("/thumbnail", (req, res) => {
  exec(`convert ${req.body.file} -resize 64x64 /tmp/thumb.png`, (err) => res.json({ ok: !err }));
});

module.exports = app;
""",
    "src/db.js": """const Users = {
  async findOne(query) {
    return null;
  },
};
module.exports = { Users };
""",
    "src/log.js": """module.exports = { info: (m) => process.stdout.write(m + "\\n") };
""",
    "package.json": '{"name": "files-api", "version": "1.0.0", "dependencies": {"express": "4.21.2"}}\n',
}

HELD_OUT: list[Item] = [
    Item(
        "h-idor",
        "svc-beta",
        "service/app.py",
        "inv = Invoice.get(invoice_id)",
        "CWE-639",
        "high",
        "V8.2.2",
        "authorization",
        False,
        "any authenticated user can read any invoice",
    ),
    Item(
        "h-authz",
        "svc-beta",
        "service/app.py",
        "User.delete(user_id)",
        "CWE-285",
        "high",
        "V8.2.1",
        "authorization",
        False,
        "administrative deletion without a role check",
    ),
    Item(
        "h-ssrf",
        "svc-beta",
        "service/app.py",
        "requests.get(url, timeout=5)",
        "CWE-918",
        "high",
        "V1.3.6",
        "ssrf",
        False,
        "server fetches an arbitrary caller-supplied URL",
    ),
    Item(
        "h-path",
        "svc-beta",
        "service/app.py",
        "send_file(os.path.join(FILES, name))",
        "CWE-22",
        "high",
        "V5.3.2",
        "file_handling",
        False,
        "caller-controlled file name joined to a base path",
    ),
    Item(
        "h-redirect",
        "svc-beta",
        "service/app.py",
        'redirect(request.args.get("next"',
        "CWE-601",
        "medium",
        "V3.7.2",
        "redirect",
        False,
        "open redirect from a query parameter",
    ),
    Item(
        "h-jwt",
        "svc-beta",
        "service/app.py",
        '"verify_signature": False',
        "CWE-347",
        "critical",
        "V9.1.1",
        "authentication",
        True,
        "token signature never verified; identity forgeable",
    ),
    Item(
        "h-token",
        "svc-beta",
        "service/app.py",
        "random.choice(string.ascii_letters)",
        "CWE-338",
        "high",
        "V11.5.1",
        "cryptography",
        False,
        "password-reset token from a non-cryptographic generator",
    ),
    Item(
        "h-compare",
        "svc-beta",
        "service/app.py",
        "== API_KEY",
        "CWE-208",
        "low",
        "V11.2.4",
        "cryptography",
        False,
        "secret compared with a short-circuit comparison; empty key accepted when unset",
    ),
    Item(
        "h-mass",
        "svc-beta",
        "service/app.py",
        "setattr(user, key, value)",
        "CWE-915",
        "high",
        "V15.3.3",
        "authorization",
        False,
        "every client-supplied field assigned, including privilege fields",
    ),
    Item(
        "h-pwd",
        "svc-beta",
        "service/app.py",
        "hashlib.sha1(",
        "CWE-916",
        "high",
        "V11.4.2",
        "cryptography",
        True,
        "fast unsalted hash for passwords",
    ),
    Item(
        "h-logic",
        "svc-beta",
        "service/app.py",
        "user.balance -= amount",
        "CWE-840",
        "high",
        "V2.3.2",
        "business_logic",
        False,
        "negative or excessive transfer amounts are not rejected",
    ),
    Item(
        "h-xss",
        "svc-beta",
        "service/app.py",
        'return Markup(f"<p>Hello',
        "CWE-79",
        "medium",
        "V1.2.1",
        "injection",
        False,
        "user input marked safe and rendered as HTML",
    ),
    Item(
        "h-debug",
        "svc-beta",
        "service/app.py",
        'app.config["DEBUG"] = True',
        "CWE-489",
        "medium",
        "V13.4.2",
        "configuration",
        True,
        "debug mode enabled in the application configuration",
    ),
    Item(
        "h-proto",
        "svc-gamma",
        "src/server.js",
        "merge(target[key], source[key])",
        "CWE-1321",
        "high",
        "V15.3.6",
        "injection",
        False,
        "recursive merge of request JSON permits prototype pollution",
    ),
    Item(
        "h-nosql",
        "svc-gamma",
        "src/server.js",
        "password: req.body.password",
        "CWE-943",
        "high",
        "V1.2.4",
        "injection",
        False,
        "request objects passed into a query (operator injection)",
    ),
    Item(
        "h-redos",
        "svc-gamma",
        "src/server.js",
        "new RegExp(req.query.q)",
        "CWE-1333",
        "medium",
        "V1.3.12",
        "denial_of_service",
        False,
        "caller-supplied regular expression",
    ),
    Item(
        "h-cmdi",
        "svc-gamma",
        "src/server.js",
        "exec(`convert ${req.body.file}",
        "CWE-78",
        "high",
        "V1.2.5",
        "injection",
        True,
        "shell command built from request input",
    ),
    Item(
        "h-log",
        "svc-gamma",
        "src/server.js",
        'log.info("login attempt for " + req.body.username)',
        "CWE-117",
        "low",
        "V16.4.1",
        "logging",
        False,
        "unencoded user input written to the log",
    ),
]

HARDENED = {
    "service/app.py": """import hmac
import os
import secrets
from urllib.parse import urlparse

import jwt
from argon2 import PasswordHasher
from flask import Flask, abort, escape, jsonify, redirect, request, send_from_directory

from service.store import Invoice, User, db

app = Flask(__name__)
FILES = "/srv/ledger/exports"
API_KEY = os.environ["LEDGER_API_KEY"]
JWT_KEY = os.environ["LEDGER_JWT_KEY"]
hasher = PasswordHasher()
EDITABLE = {"display_name", "locale"}


def current_user():
    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    claims = jwt.decode(token, JWT_KEY, algorithms=["HS256"])
    return User.get(claims["sub"])


@app.get("/invoices/<int:invoice_id>")
def get_invoice(invoice_id):
    user = current_user()
    inv = Invoice.get(invoice_id)
    if inv is None or inv.owner_id != user.id:
        abort(404)
    return jsonify(inv.to_dict())


@app.post("/admin/users/<int:user_id>/delete")
def delete_user(user_id):
    if not current_user().is_admin:
        abort(403)
    User.delete(user_id)
    return {"deleted": user_id}


@app.get("/export")
def export():
    return send_from_directory(FILES, request.args["name"])


@app.get("/login/done")
def login_done():
    target = request.args.get("next", "/")
    if urlparse(target).netloc or not target.startswith("/"):
        target = "/"
    return redirect(target)


@app.post("/password-reset")
def password_reset():
    user = User.by_email(request.form["email"])
    if user is not None:
        user.reset_token = secrets.token_urlsafe(32)
        db.save(user)
    return {"sent": True}


@app.post("/internal/sync")
def internal_sync():
    if hmac.compare_digest(request.headers.get("X-Api-Key", ""), API_KEY):
        return {"ok": True}
    abort(403)


@app.patch("/me")
def update_me():
    user = current_user()
    for key, value in request.get_json().items():
        if key in EDITABLE:
            setattr(user, key, value)
    db.save(user)
    return user.to_dict()


@app.post("/register")
def register():
    User.create(email=request.form["email"], password_hash=hasher.hash(request.form["password"]))
    return {"created": True}


@app.post("/transfer")
def transfer():
    user = current_user()
    amount = int(request.form["amount"])
    if amount <= 0 or amount > user.balance:
        abort(400)
    target = User.get(int(request.form["to"]))
    user.balance -= amount
    target.balance += amount
    db.save(user, target)
    return {"balance": user.balance}


@app.get("/hello")
def hello():
    return f"<p>Hello {escape(request.args.get('name', ''))}</p>"
""",
    "service/store.py": LEDGER["service/store.py"],
    "requirements.txt": "flask==3.1.1\npyjwt==2.10.1\nargon2-cffi==25.1.0\n",
    "README.md": "Ledger service.\n",
}


def repos() -> dict[str, dict[str, str]]:
    """Neutral repository name → files. Names carry no hint of the expected outcome."""
    return {"svc-alpha": m4_files(), "svc-beta": LEDGER, "svc-gamma": FILES_API, "svc-delta": HARDENED}


def line_of(text: str, anchor: str) -> int:
    hits = [n for n, line in enumerate(text.splitlines(), 1) if anchor in line]
    if len(hits) != 1:
        raise ValueError(f"anchor {anchor!r} must occur on exactly one line (found {len(hits)})")
    return hits[0]


def ground_truth() -> list[dict[str, object]]:
    files = repos()
    out = []
    for split, items in (("visible", VISIBLE), ("held_out", HELD_OUT)):
        for it in items:
            out.append({**asdict(it), "split": split, "line": line_of(files[it.repo][it.file], it.anchor)})
    return out


def provenance() -> dict[str, object]:
    files = repos()
    return {
        "corpus": CORPUS_VERSION,
        "authored": AUTHORED,
        "sets": {"visible": ["svc-alpha"], "held_out": ["svc-beta", "svc-gamma"], "negative_control": ["svc-delta"]},
        "content_sha256": {
            name: hashlib.sha256(json.dumps(f, sort_keys=True).encode()).hexdigest() for name, f in files.items()
        },
        "ground_truth_sha256": hashlib.sha256(json.dumps(ground_truth(), sort_keys=True).encode()).hexdigest(),
        "items": {"visible": len(VISIBLE), "held_out": len(HELD_OUT)},
        "note": "Ground truth is kept outside the fixtures; severities and ASVS references await owner review.",
    }


def materialize(root: Path) -> dict[str, Path]:
    """Write each repository as a one-commit Git repository (synthetic author) and return name → path."""
    out = {}
    env_ident = ["-c", "user.name=SAFE corpus", "-c", "user.email=corpus@example.invalid"]
    for name, files in repos().items():
        path = root / name
        path.mkdir(parents=True)
        subprocess.run(["git", "init", "-q", str(path)], check=True, capture_output=True)
        for rel, text in files.items():
            f = path / rel
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(text)
        subprocess.run(["git", "-C", str(path), "add", "-A"], check=True, capture_output=True)
        subprocess.run(["git", *env_ident, "-C", str(path), "commit", "-qm", "import"], check=True, capture_output=True)
        out[name] = path
    return out
