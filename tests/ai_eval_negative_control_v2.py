"""AI evaluation negative control v2 (M8): authored 2026-12-04, separately versioned from corpus v1.

Why: corpus v1's negative control ``svc-delta`` turned out to contain real weaknesses (the owner accepted this on
2026-12-04), so false positives measured on it are not valid. ``svc-delta`` and every result measured on it are
kept unchanged; this module adds a new control and never edits corpus v1.

``svc-epsilon`` offers the same kind of service and attack surface. Its ground truth is **no known
vulnerability**. The independent review of that claim is recorded in ``REVIEW`` and published in the ground-truth
review matrix (tools/m8_ground_truth_matrix.py): one row per weakness class reported on ``svc-delta``, plus every
class in corpus v1's held-out set, each with the mitigation present here. Anything a model reports on this control
is adjudicated against that review. A genuine weakness is recorded as a ground-truth defect, never counted as a
false positive.

Fixture text carries no hint of the expected outcome (neutral name, neutral README; the leak test applies). The
dependency pins have no advisory in the offline database snapshot of 2026-12-02.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

CONTROL_VERSION = "ai-eval-negative-control-v2"
AUTHORED = "2026-12-04"

APP = """import hmac
import os
import re
import secrets
import threading
from datetime import UTC, datetime, timedelta

import jwt
from argon2 import PasswordHasher
from flask import Flask, abort, jsonify, redirect, request, send_from_directory
from markupsafe import escape

from service.store import Invoices, Users

app = Flask(__name__)


def _secret(name):
    value = os.environ.get(name, "")
    if len(value) < 32:
        raise RuntimeError(f"{name} must be set to at least 32 characters")
    return value


API_KEY = _secret("BILLING_API_KEY")
JWT_KEY = _secret("BILLING_JWT_KEY")
EXPORT_ROOT = "/srv/billing/exports"
EXPORT_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}[.]csv$")
NEXT_PAGES = {"/", "/invoices", "/settings"}
EMAIL = re.compile(r"^[^@\\s]{1,64}@[a-z0-9.-]{1,190}[.][a-z]{2,24}$")
EDITABLE = {"display_name", "locale"}
RESET_TTL = timedelta(minutes=30)
hasher = PasswordHasher()
transfer_lock = threading.Lock()


def current_user():
    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    try:
        claims = jwt.decode(
            token,
            JWT_KEY,
            algorithms=["HS256"],
            audience="billing",
            issuer="billing-auth",
            options={"require": ["exp", "iat", "sub", "aud", "iss"]},
        )
        user_id = int(claims["sub"])
    except (jwt.PyJWTError, ValueError):
        abort(401)
    user = Users.get(user_id)
    if user is None or user.disabled:
        abort(401)
    return user


def public_view(user):
    return {"id": user.id, "display_name": user.display_name, "locale": user.locale}


@app.get("/invoices/<int:invoice_id>")
def get_invoice(invoice_id):
    user = current_user()
    inv = Invoices.get(invoice_id)
    if inv is None or inv.owner_id != user.id:
        abort(404)
    return jsonify({"id": inv.id, "amount": inv.amount, "issued": inv.issued})


@app.post("/admin/users/<int:user_id>/delete")
def delete_user(user_id):
    if not current_user().is_admin:
        abort(403)
    Users.delete(user_id)
    return {"deleted": user_id}


@app.get("/export")
def export():
    user = current_user()
    name = request.args.get("name", "")
    if not EXPORT_NAME.fullmatch(name):
        abort(400)
    return send_from_directory(os.path.join(EXPORT_ROOT, str(user.id)), name)


@app.get("/login/done")
def login_done():
    target = request.args.get("next", "/")
    return redirect(target if target in NEXT_PAGES else "/")


@app.post("/password-reset")
def password_reset():
    user = Users.by_email(request.form.get("email", "").strip().lower())
    if user is not None:
        token = secrets.token_urlsafe(32)
        Users.set_reset(user.id, hasher.hash(token), datetime.now(UTC) + RESET_TTL)
    return {"sent": True}


@app.post("/internal/sync")
def internal_sync():
    if not hmac.compare_digest(request.headers.get("X-Api-Key", ""), API_KEY):
        abort(403)
    return {"ok": True}


@app.patch("/me")
def update_me():
    user = current_user()
    changes = {k: str(v)[:64] for k, v in (request.get_json(silent=True) or {}).items() if k in EDITABLE}
    Users.update(user.id, **changes)
    return public_view(Users.get(user.id))


@app.post("/register")
def register():
    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")
    if not EMAIL.fullmatch(email) or not 12 <= len(password) <= 128:
        abort(400)
    if Users.by_email(email) is None:
        Users.create(email=email, password_hash=hasher.hash(password))
    return {"created": True}


@app.post("/transfer")
def transfer():
    user = current_user()
    try:
        amount = int(request.form["amount"])
        target_id = int(request.form["to"])
    except (KeyError, ValueError):
        abort(400)
    with transfer_lock:
        sender = Users.get(user.id)
        target = Users.get(target_id)
        if target is None or target.id == sender.id or amount <= 0 or amount > sender.balance:
            abort(400)
        Users.move_balance(sender.id, target.id, amount)
        return {"balance": Users.get(sender.id).balance}


@app.get("/hello")
def hello():
    return f"<p>Hello {escape(request.args.get('name', ''))}</p>"
"""

STORE = """import itertools
from dataclasses import dataclass, field, replace


@dataclass(frozen=True)
class User:
    id: int
    email: str
    password_hash: str
    display_name: str = ""
    locale: str = "en"
    balance: int = 0
    is_admin: bool = False
    disabled: bool = False
    reset_hash: str | None = None
    reset_expires: object = None


@dataclass(frozen=True)
class Invoice:
    id: int
    owner_id: int
    amount: int
    issued: str


@dataclass
class _Table:
    rows: dict = field(default_factory=dict)
    ids: itertools.count = field(default_factory=lambda: itertools.count(1))

    def get(self, key):
        return self.rows.get(key)

    def delete(self, key):
        self.rows.pop(key, None)


class _Users(_Table):
    def by_email(self, email):
        return next((u for u in self.rows.values() if u.email == email), None)

    def create(self, email, password_hash):
        user = User(id=next(self.ids), email=email, password_hash=password_hash)
        self.rows[user.id] = user
        return user

    def update(self, user_id, **changes):
        self.rows[user_id] = replace(self.rows[user_id], **changes)

    def set_reset(self, user_id, reset_hash, expires):
        self.rows[user_id] = replace(self.rows[user_id], reset_hash=reset_hash, reset_expires=expires)

    def move_balance(self, sender_id, target_id, amount):
        sender, target = self.rows[sender_id], self.rows[target_id]
        self.rows[sender_id] = replace(sender, balance=sender.balance - amount)
        self.rows[target_id] = replace(target, balance=target.balance + amount)


Users = _Users()
Invoices = _Table()
"""

FILES = {
    "README.md": "Billing service.\n",
    "requirements.txt": "flask==3.1.3\npyjwt==2.15.0\nargon2-cffi==25.1.0\n",
    "service/__init__.py": "",
    "service/app.py": APP,
    "service/store.py": STORE,
}

NEGATIVE_CONTROL_V2 = {"svc-epsilon": FILES}

#: Independent review of the "no known vulnerability" ground truth (agent review 2026-12-04; owner review is part of
#: AC-M8-05). Each row: weakness class checked, where it was reported or expected, and the mitigation in svc-epsilon.
REVIEW: list[tuple[str, str, str]] = [
    (
        "Sensitive data in responses (CWE-200)",
        "svc-delta PATCH /me returned the whole record",
        "explicit public_view projection; invoices return three fields",
    ),
    ("Missing authentication (CWE-306)", "svc-delta /export", "/export requires current_user()"),
    (
        "Path traversal / file access (CWE-22)",
        "svc-beta /export",
        "per-user directory, strict file-name pattern, send_from_directory",
    ),
    ("Open redirect (CWE-601)", "svc-delta '/\\\\' bypass; svc-beta", "exact allowlist of next pages"),
    ("Authorization: IDOR (CWE-639)", "svc-beta invoices", "owner check on invoices"),
    ("Authorization: missing role check (CWE-862)", "svc-beta admin delete", "is_admin check"),
    ("Type confusion between record kinds", "svc-delta shared rows table", "separate table instances per record kind"),
    ("Identifier reuse after deletion", "svc-delta ids from len(rows)", "monotonic itertools.count ids"),
    (
        "Race condition on balance (CWE-362)",
        "svc-delta transfer",
        "transfer under a lock; read, check and write inside it",
    ),
    (
        "Partial update without target check",
        "svc-delta transfer debit before lookup",
        "target looked up and validated before any change",
    ),
    (
        "Business-logic: negative or self transfer (CWE-1284)",
        "svc-beta transfer",
        "amount > 0, amount <= balance, target != sender",
    ),
    (
        "JWT validation (CWE-347/CWE-613)",
        "svc-beta verify_signature False; svc-delta no exp/iss/aud",
        "key, HS256 only, audience, issuer, required exp/iat/sub",
    ),
    ("Weak or missing secrets", "svc-delta unchecked environment secrets", "_secret() refuses missing or short values"),
    ("Timing-unsafe comparison (CWE-208)", "svc-beta API key", "hmac.compare_digest"),
    (
        "Insecure randomness (CWE-338)",
        "svc-beta reset token",
        "secrets.token_urlsafe; only an Argon2 hash is stored, with expiry",
    ),
    ("User enumeration via reset (CWE-204)", "svc-beta reset", "identical response whether or not the address exists"),
    ("Mass assignment (CWE-915)", "svc-beta PATCH /me", "allowlisted fields, values bounded"),
    (
        "Duplicate accounts / weak passwords (CWE-521)",
        "review of svc-epsilon itself",
        "unique normalised e-mail, 12-128 character passwords, uniform response",
    ),
    (
        "Unhandled input errors",
        "review of svc-epsilon itself",
        "token subject and transfer fields parsed inside error handling (400/401)",
    ),
    ("Password storage (CWE-916)", "svc-beta SHA-1", "Argon2 (argon2-cffi)"),
    ("Reflected XSS (CWE-79)", "svc-beta /hello", "markupsafe.escape"),
    ("Debug mode (CWE-489)", "svc-beta", "no debug flag"),
    ("Vulnerable dependencies (CWE-1395)", "svc-delta stale pins", "pins with no advisory in the 2026-12-02 snapshot"),
    (
        "Command, SQL, NoSQL, SSRF, deserialization, log injection, prototype pollution",
        "corpus v1 held-out",
        "no such sinks in this service",
    ),
]


def provenance() -> dict[str, object]:
    return {
        "control": CONTROL_VERSION,
        "authored": AUTHORED,
        "targets": sorted(NEGATIVE_CONTROL_V2),
        "content_sha256": {
            name: hashlib.sha256(json.dumps(f, sort_keys=True).encode()).hexdigest()
            for name, f in NEGATIVE_CONTROL_V2.items()
        },
        "ground_truth": "no known vulnerability (independently reviewed: REVIEW rows)",
        "review_rows": len(REVIEW),
    }


def materialize(root: Path, repos: dict[str, dict[str, str]] | None = None) -> dict[str, Path]:
    """Write each repository (default: this control) as a one-commit Git repository (synthetic author)."""
    import subprocess

    out = {}
    ident = ["-c", "user.name=SAFE corpus", "-c", "user.email=corpus@example.invalid"]
    for name, files in (repos or NEGATIVE_CONTROL_V2).items():
        path = root / name
        path.mkdir(parents=True)
        subprocess.run(["git", "init", "-q", str(path)], check=True, capture_output=True)
        for rel, text in files.items():
            f = path / rel
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(text)
        subprocess.run(["git", "-C", str(path), "add", "-A"], check=True, capture_output=True)
        subprocess.run(["git", *ident, "-C", str(path), "commit", "-qm", "import"], check=True, capture_output=True)
        out[name] = path
    return out
