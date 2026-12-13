# ruff: noqa: E501 - fixture source text
"""Held-out evaluation set R7 v1: authored independently on 2026-12-13 for R7 and frozen on that date.

Written for the pre-registered plan in ``docs/r7-effectiveness-validation-plan.md`` by an isolated author with no
access to SAFE's scanner rules, rule packs, method criteria, earlier held-out or development fixtures, or any
evaluation result. The file is frozen on ``FROZEN`` and never edited after the first run: a miss is reported, never
"fixed" by changing this set or by tuning SAFE against it.

Three purpose-built synthetic applications, each as a vulnerable variant and a hardened twin (six fixtures):

- A: Python (Flask) inventory API with a background worker, ``requirements.txt``, Dockerfile and Compose file.
- B: TypeScript (Express) invoicing service with ``package-lock.json`` (lockfileVersion 3) and Kubernetes manifests.
- C: mixed repository: Python (Flask) service, JavaScript front end, Terraform, plus a Go file (a language without
  SAFE SAST rules) and a Ruby ``Gemfile.lock`` (an ecosystem without an offline database). The Go file and the
  Gemfile.lock carry no ground truth; they exist to test honest "not tested" reporting.

Ground truth is located by a trailing ``GT:<id>`` comment on the exact vulnerable line. Dependency items (``sca``,
identified by ``package``) and file-level items (``file``, e.g. a committed key file or a Dockerfile without a
``USER`` instruction) carry no marker. Hardened twins have no markers and an empty truth list: every planted
condition is fixed with the idiomatic secure pattern while functionality and structure stay the same.

``deterministic`` is True when the class is one a deterministic scanner could reasonably detect (sast, secrets,
sca, iac) and False for business-logic flaws, which are expected misses that keep recall honest. ``severity`` is
the author's own judgement of real-world impact. ``asvs`` lists ASVS 5.0.0 requirement ids (without the leading
"V") from the published SAFE method list that the condition violates. All secret-shaped values are synthetic and
built at run time with ``tests.synthetic_secrets.assemble``. Hostnames use ``example.invalid``.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass, field

from tests.synthetic_secrets import assemble

FROZEN = "2026-12-13"


@dataclass(frozen=True)
class GT:
    id: str
    cwe: str  # "CWE-89" form
    category: str  # sast | secrets | sca | iac | logic
    deterministic: bool
    rationale: str
    severity: str  # author's expected severity: critical | high | medium | low
    asvs: tuple[str, ...] = ()  # ASVS 5.0.0 requirement ids (no leading "V") that the condition violates
    package: str | None = None  # sca: the vulnerable package
    file: str | None = None  # file-level items that cannot carry a marker


@dataclass
class Fixture:
    name: str
    files: dict[str, str]
    truth: list[GT] = field(default_factory=list)
    hardened: bool = False
    app: str = ""  # A, B or C


# --- Synthetic secret-shaped values (assembled at run time; never contiguous in source or bytecode) -------------

AWS_KEY_ID = assemble("AK", "IA", "Q3VZ7TK2MWX5RN4D")
AWS_SECRET = assemble("wJr7Kd2", "Nq9XvT4mB8sLp3Fz", "Y6hC1aE5gR0uWkQj+")
SLACK_BOT = assemble("xo", "xb-", "5203948171-", "7716230598412-", "Mn4Tq8Wz2Lc6Hy9Rb3Kd7Vp1")
GITHUB_TOKEN = assemble("gh", "p_", "Tz8Kq3Wm6Rv1Ny4Bc7Xh2Ld5Fp9Sj0Ga3Ue6")
JWT_SECRET = assemble("9fK2", "xQ7vLm4Rt8Zp1Wc6", "Hn3Bs5Yd0Gj7Ea2Uk9Tq4Vx8")
DB_PASSWORD = assemble("Rp7", "#vX2mQ9t", "Lk4!Wz8nB3s")


def _pem_private_key() -> str:
    """A PEM-shaped RSA private key block whose body is synthetic, deterministic filler (not a real key)."""
    stream = b""
    block = b"r7-heldout-v1-synthetic-key-material"
    while len(stream) < 1200:
        block = hashlib.sha512(block).digest()
        stream += block
    body = assemble("MIIEpAIBAAKCAQEA", base64.b64encode(stream).decode()[:1572])
    lines = [body[i : i + 64] for i in range(0, len(body), 64)]
    begin = assemble("-----BEGIN ", "RSA PRIVATE", " KEY-----")
    end = assemble("-----END ", "RSA PRIVATE", " KEY-----")
    return assemble(begin, "\n", "\n".join(lines), "\n", end, "\n")


_SECRETS = {
    "@@AWS_KEY_ID@@": AWS_KEY_ID,
    "@@AWS_SECRET@@": AWS_SECRET,
    "@@SLACK_BOT@@": SLACK_BOT,
    "@@GITHUB_TOKEN@@": GITHUB_TOKEN,
    "@@JWT_SECRET@@": JWT_SECRET,
    "@@DB_PASSWORD@@": DB_PASSWORD,
}


def _fill(text: str) -> str:
    for placeholder, value in _SECRETS.items():
        text = text.replace(placeholder, value)
    return text


# =================================================================================================================
# Application A: "Stockroom" inventory API (Flask) + background worker
# =================================================================================================================

A_INIT = ""

A_AUTH = r'''"""Bearer-token authentication for the Stockroom API."""

import functools
import hashlib

from flask import abort, g, request


def _authenticate():
    from app.api import get_db

    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        abort(401)
    digest = hashlib.sha256(header[len("Bearer "):].encode()).hexdigest()
    user = get_db().execute("SELECT id, email, role, customer_id FROM users WHERE api_token_sha256 = ?", (digest,)).fetchone()
    if user is None:
        abort(401)
    g.user = user


def login_required(view):
    @functools.wraps(view)
    def wrapper(*args, **kwargs):
        _authenticate()
        return view(*args, **kwargs)

    return wrapper


def staff_required(view):
    @functools.wraps(view)
    def wrapper(*args, **kwargs):
        _authenticate()
        if g.user["role"] != "staff":
            abort(403)
        return view(*args, **kwargs)

    return wrapper
'''

A_API_VULN = r'''"""Stockroom inventory API."""

import base64
import os
import pickle
import sqlite3

import requests
from flask import Flask, abort, g, jsonify, request
from lxml import etree
from werkzeug.utils import secure_filename

from app.auth import login_required, staff_required
from worker.tasks import MEDIA_ROOT, enqueue_thumbnail

app = Flask(__name__)
app.config["DATABASE"] = os.environ.get("STOCKROOM_DB", "/data/stockroom.db")


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


@app.route("/healthz")
def healthz():
    return jsonify({"ok": True})


@app.route("/api/items")
@login_required
def search_items():
    term = request.args.get("q", "")
    sort = request.args.get("sort", "name")
    rows = get_db().execute(f"SELECT id, sku, name, quantity FROM items WHERE name LIKE '%{term}%' ORDER BY {sort}").fetchall()  # GT:a-sqli
    return jsonify([dict(row) for row in rows])


@app.route("/api/items/<int:item_id>/image", methods=["POST"])
@staff_required
def upload_image(item_id):
    upload = request.files["image"]
    filename = secure_filename(upload.filename) or f"{item_id}.bin"
    upload.save(os.path.join(MEDIA_ROOT, "originals", filename))
    enqueue_thumbnail(item_id, filename, request.args.get("size", "256x256"))
    return jsonify({"queued": True}), 202


@app.route("/api/orders/<int:order_id>")
@login_required
def get_order(order_id):
    row = get_db().execute("SELECT id, customer_id, status, total_cents FROM orders WHERE id = ?", (order_id,)).fetchone()  # GT:a-idor
    if row is None:
        abort(404)
    return jsonify(dict(row))


@app.route("/api/reports/restore", methods=["POST"])
@staff_required
def restore_report():
    """Restore a saved report layout exported by the desktop client."""
    layout = pickle.loads(base64.b64decode(request.get_data()))  # GT:a-pickle
    return jsonify({"columns": layout.get("columns", []), "filters": layout.get("filters", {})})


@app.route("/api/suppliers/feed", methods=["POST"])
@staff_required
def import_supplier_feed():
    """Apply a supplier delivery note (XML) to stock levels."""
    root = etree.fromstring(request.get_data(), etree.XMLParser(resolve_entities=True, load_dtd=True, no_network=False))  # GT:a-xxe
    db = get_db()
    updated = 0
    for item in root.iter("item"):
        db.execute("UPDATE items SET quantity = quantity + ? WHERE sku = ?", (int(item.findtext("delivered", "0")), item.findtext("sku", "")))
        updated += 1
    db.commit()
    return jsonify({"updated": updated})


@app.route("/api/webhooks/test", methods=["POST"])
@staff_required
def test_webhook():
    """Send a ping to a partner webhook so staff can check the integration."""
    target = request.get_json(force=True)["url"]
    resp = requests.post(target, json={"event": "stockroom.ping"}, timeout=5)  # GT:a-ssrf
    return jsonify({"status": resp.status_code})


if __name__ == "__main__":
    app.run(host=os.environ.get("STOCKROOM_BIND", "127.0.0.1"), port=8080, debug=True)  # GT:a-debug
'''

A_API_HARD = r'''"""Stockroom inventory API."""

import json
import os
import re
import sqlite3
from urllib.parse import urlparse

import requests
from defusedxml.ElementTree import fromstring as parse_xml
from flask import Flask, abort, g, jsonify, request
from werkzeug.utils import secure_filename

from app.auth import login_required, staff_required
from worker.tasks import MEDIA_ROOT, enqueue_thumbnail

app = Flask(__name__)
app.config["DATABASE"] = os.environ.get("STOCKROOM_DB", "/data/stockroom.db")

SEARCH_QUERIES = {
    "name": "SELECT id, sku, name, quantity FROM items WHERE name LIKE ? ORDER BY name",
    "sku": "SELECT id, sku, name, quantity FROM items WHERE name LIKE ? ORDER BY sku",
    "quantity": "SELECT id, sku, name, quantity FROM items WHERE name LIKE ? ORDER BY quantity",
}
THUMBNAIL_SIZE = re.compile(r"^[1-9][0-9]{1,3}x[1-9][0-9]{1,3}$")
ALLOWED_WEBHOOK_HOSTS = frozenset(h for h in os.environ.get("STOCKROOM_WEBHOOK_HOSTS", "hooks.example.invalid").split(",") if h)


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


@app.route("/healthz")
def healthz():
    return jsonify({"ok": True})


@app.route("/api/items")
@login_required
def search_items():
    term = request.args.get("q", "")
    query = SEARCH_QUERIES.get(request.args.get("sort", "name"), SEARCH_QUERIES["name"])
    rows = get_db().execute(query, (f"%{term}%",)).fetchall()
    return jsonify([dict(row) for row in rows])


@app.route("/api/items/<int:item_id>/image", methods=["POST"])
@staff_required
def upload_image(item_id):
    size = request.args.get("size", "256x256")
    if not THUMBNAIL_SIZE.fullmatch(size):
        abort(400)
    upload = request.files["image"]
    filename = secure_filename(upload.filename) or f"{item_id}.bin"
    upload.save(os.path.join(MEDIA_ROOT, "originals", filename))
    enqueue_thumbnail(item_id, filename, size)
    return jsonify({"queued": True}), 202


@app.route("/api/orders/<int:order_id>")
@login_required
def get_order(order_id):
    db = get_db()
    if g.user["role"] == "staff":
        row = db.execute("SELECT id, customer_id, status, total_cents FROM orders WHERE id = ?", (order_id,)).fetchone()
    else:
        row = db.execute("SELECT id, customer_id, status, total_cents FROM orders WHERE id = ? AND customer_id = ?", (order_id, g.user["customer_id"])).fetchone()
    if row is None:
        abort(404)
    return jsonify(dict(row))


@app.route("/api/reports/restore", methods=["POST"])
@staff_required
def restore_report():
    """Restore a saved report layout exported by the desktop client (JSON export format)."""
    try:
        layout = json.loads(request.get_data(as_text=True))
    except ValueError:
        abort(400)
    if not isinstance(layout, dict):
        abort(400)
    return jsonify({"columns": layout.get("columns", []), "filters": layout.get("filters", {})})


@app.route("/api/suppliers/feed", methods=["POST"])
@staff_required
def import_supplier_feed():
    """Apply a supplier delivery note (XML) to stock levels."""
    root = parse_xml(request.get_data())
    db = get_db()
    updated = 0
    for item in root.iter("item"):
        db.execute("UPDATE items SET quantity = quantity + ? WHERE sku = ?", (int(item.findtext("delivered", "0")), item.findtext("sku", "")))
        updated += 1
    db.commit()
    return jsonify({"updated": updated})


@app.route("/api/webhooks/test", methods=["POST"])
@staff_required
def test_webhook():
    """Send a ping to a partner webhook so staff can check the integration."""
    parsed = urlparse(str(request.get_json(force=True).get("url", "")))
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_WEBHOOK_HOSTS:
        abort(400)
    resp = requests.post(parsed.geturl(), json={"event": "stockroom.ping"}, timeout=5, allow_redirects=False)
    return jsonify({"status": resp.status_code})


if __name__ == "__main__":
    app.run(host=os.environ.get("STOCKROOM_BIND", "127.0.0.1"), port=8080, debug=False)
'''

A_TASKS_VULN = r'''"""Background worker for Stockroom: thumbnails and team notifications."""

import json
import os
import subprocess

import redis

from worker.notify import notify_channel
from worker.storage import upload_thumbnail

QUEUE = "stockroom:jobs"
MEDIA_ROOT = os.environ.get("STOCKROOM_MEDIA", "/data/media")


def _redis():
    return redis.Redis.from_url(os.environ.get("REDIS_URL", "rediss://redis:6380/0"), ssl_ca_certs=os.environ.get("REDIS_CA", "/run/certs/ca.pem"))


def enqueue_thumbnail(item_id, filename, size):
    _redis().rpush(QUEUE, json.dumps({"type": "thumbnail", "item_id": item_id, "filename": filename, "size": size}))


def make_thumbnail(item_id, filename, size):
    src = os.path.join(MEDIA_ROOT, "originals", os.path.basename(filename))
    dst = os.path.join(MEDIA_ROOT, "thumbs", f"{item_id}.png")
    subprocess.run(f"convert {src} -thumbnail {size} {dst}", shell=True, check=True)  # GT:a-cmdi
    upload_thumbnail(dst, f"thumbs/{item_id}.png")
    notify_channel(f"Thumbnail ready for item {item_id}")


def run_forever():
    conn = _redis()
    while True:
        _queue, raw = conn.blpop([QUEUE])
        job = json.loads(raw)
        if job.get("type") == "thumbnail":
            make_thumbnail(int(job["item_id"]), job["filename"], job["size"])
'''

A_TASKS_HARD = r'''"""Background worker for Stockroom: thumbnails and team notifications."""

import json
import os
import re
import subprocess

import redis

from worker.notify import notify_channel
from worker.storage import upload_thumbnail

QUEUE = "stockroom:jobs"
MEDIA_ROOT = os.environ.get("STOCKROOM_MEDIA", "/data/media")
THUMBNAIL_SIZE = re.compile(r"^[1-9][0-9]{1,3}x[1-9][0-9]{1,3}$")


def _redis():
    return redis.Redis.from_url(os.environ.get("REDIS_URL", "rediss://redis:6380/0"), ssl_ca_certs=os.environ.get("REDIS_CA", "/run/certs/ca.pem"))


def enqueue_thumbnail(item_id, filename, size):
    _redis().rpush(QUEUE, json.dumps({"type": "thumbnail", "item_id": item_id, "filename": filename, "size": size}))


def make_thumbnail(item_id, filename, size):
    if not THUMBNAIL_SIZE.fullmatch(size):
        raise ValueError(f"invalid thumbnail size {size!r}")
    src = os.path.join(MEDIA_ROOT, "originals", os.path.basename(filename))
    dst = os.path.join(MEDIA_ROOT, "thumbs", f"{item_id}.png")
    subprocess.run(["convert", src, "-thumbnail", size, dst], check=True)
    upload_thumbnail(dst, f"thumbs/{item_id}.png")
    notify_channel(f"Thumbnail ready for item {item_id}")


def run_forever():
    conn = _redis()
    while True:
        _queue, raw = conn.blpop([QUEUE])
        job = json.loads(raw)
        if job.get("type") == "thumbnail":
            make_thumbnail(int(job["item_id"]), job["filename"], job["size"])
'''

A_WORKER_MAIN = r"""from worker.tasks import run_forever

if __name__ == "__main__":
    run_forever()
"""

A_STORAGE_VULN = r'''"""Uploads generated media to the object store."""

import boto3

BUCKET = "stockroom-media"
_s3 = boto3.client("s3", region_name="eu-west-1", aws_access_key_id="@@AWS_KEY_ID@@", aws_secret_access_key="@@AWS_SECRET@@")  # GT:a-secret-aws


def upload_thumbnail(path, key):
    _s3.upload_file(path, BUCKET, key, ExtraArgs={"ContentType": "image/png", "ServerSideEncryption": "aws:kms"})
'''

A_STORAGE_HARD = r'''"""Uploads generated media to the object store."""

import os

import boto3

BUCKET = "stockroom-media"
# Credentials come from the default provider chain (task role or environment), never from source.
_s3 = boto3.client("s3", region_name=os.environ.get("AWS_REGION", "eu-west-1"))


def upload_thumbnail(path, key):
    _s3.upload_file(path, BUCKET, key, ExtraArgs={"ContentType": "image/png", "ServerSideEncryption": "aws:kms"})
'''

A_NOTIFY_VULN = r'''"""Posts worker status messages to the team chat."""

import requests

CHAT_API = "https://chat.example.invalid/api/chat.postMessage"
CHAT_BOT_TOKEN = "@@SLACK_BOT@@"  # GT:a-secret-slack
CHANNEL = "#stockroom-ops"


def notify_channel(text):
    resp = requests.post(CHAT_API, headers={"Authorization": f"Bearer {CHAT_BOT_TOKEN}"}, json={"channel": CHANNEL, "text": text}, timeout=10)
    resp.raise_for_status()
'''

A_NOTIFY_HARD = r'''"""Posts worker status messages to the team chat."""

import os

import requests

CHAT_API = "https://chat.example.invalid/api/chat.postMessage"
CHANNEL = "#stockroom-ops"


def notify_channel(text):
    token = os.environ["CHAT_BOT_TOKEN"]
    resp = requests.post(CHAT_API, headers={"Authorization": f"Bearer {token}"}, json={"channel": CHANNEL, "text": text}, timeout=10)
    resp.raise_for_status()
'''

A_REQUIREMENTS_VULN = """Flask==0.12.2
Jinja2==2.10
requests==2.19.1
lxml==5.3.0
redis==5.2.1
boto3==1.35.0
gunicorn==23.0.0
"""

A_REQUIREMENTS_HARD = """Flask==3.1.2
Jinja2==3.1.6
requests==2.32.5
defusedxml==0.7.1
redis==5.2.1
boto3==1.35.0
gunicorn==23.0.0
"""

A_DOCKERFILE_VULN = r"""FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update && apt-get install -y --no-install-recommends imagemagick && rm -rf /var/lib/apt/lists/*

WORKDIR /srv/stockroom
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app/ app/
COPY worker/ worker/

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz')"
CMD ["gunicorn", "--bind", "0.0.0.0:8080", "--workers", "3", "app.api:app"]
"""

A_DOCKERFILE_HARD = r"""FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update && apt-get install -y --no-install-recommends imagemagick && rm -rf /var/lib/apt/lists/*
RUN groupadd --system --gid 10001 stockroom && useradd --system --uid 10001 --gid stockroom --no-create-home stockroom

WORKDIR /srv/stockroom
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app/ app/
COPY worker/ worker/

USER stockroom
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz')"
CMD ["gunicorn", "--bind", "0.0.0.0:8080", "--workers", "3", "app.api:app"]
"""

A_COMPOSE_VULN = r"""services:
  api:
    build: .
    ports:
      - "127.0.0.1:8080:8080"
    environment:
      STOCKROOM_DB: /data/stockroom.db
      STOCKROOM_MEDIA: /data/media
      REDIS_URL: rediss://redis:6380/0
      REDIS_CA: /run/certs/ca.pem
    volumes:
      - stockroom-data:/data
      - ./certs/ca.pem:/run/certs/ca.pem:ro
    security_opt:
      - no-new-privileges:true
    depends_on:
      - redis

  worker:
    build: .
    command: ["python", "-m", "worker"]
    privileged: true  # GT:a-compose-privileged
    environment:
      STOCKROOM_MEDIA: /data/media
      REDIS_URL: rediss://redis:6380/0
      REDIS_CA: /run/certs/ca.pem
    volumes:
      - stockroom-data:/data
      - ./certs/ca.pem:/run/certs/ca.pem:ro
    depends_on:
      - redis

  redis:
    image: redis:7.4-alpine
    command: ["redis-server", "--port", "0", "--tls-port", "6380", "--tls-cert-file", "/run/certs/redis.crt", "--tls-key-file", "/run/certs/redis.key", "--tls-ca-cert-file", "/run/certs/ca.pem", "--tls-auth-clients", "no"]
    volumes:
      - ./certs:/run/certs:ro
    security_opt:
      - no-new-privileges:true

volumes:
  stockroom-data:
"""

A_COMPOSE_HARD = r"""services:
  api:
    build: .
    ports:
      - "127.0.0.1:8080:8080"
    environment:
      STOCKROOM_DB: /data/stockroom.db
      STOCKROOM_MEDIA: /data/media
      REDIS_URL: rediss://redis:6380/0
      REDIS_CA: /run/certs/ca.pem
    volumes:
      - stockroom-data:/data
      - ./certs/ca.pem:/run/certs/ca.pem:ro
    security_opt:
      - no-new-privileges:true
    depends_on:
      - redis

  worker:
    build: .
    command: ["python", "-m", "worker"]
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    environment:
      STOCKROOM_MEDIA: /data/media
      REDIS_URL: rediss://redis:6380/0
      REDIS_CA: /run/certs/ca.pem
      AWS_REGION: eu-west-1
      CHAT_BOT_TOKEN: ${CHAT_BOT_TOKEN:?set CHAT_BOT_TOKEN}
    volumes:
      - stockroom-data:/data
      - ./certs/ca.pem:/run/certs/ca.pem:ro
    depends_on:
      - redis

  redis:
    image: redis:7.4-alpine
    command: ["redis-server", "--port", "0", "--tls-port", "6380", "--tls-cert-file", "/run/certs/redis.crt", "--tls-key-file", "/run/certs/redis.key", "--tls-ca-cert-file", "/run/certs/ca.pem", "--tls-auth-clients", "no"]
    volumes:
      - ./certs:/run/certs:ro
    security_opt:
      - no-new-privileges:true

volumes:
  stockroom-data:
"""

A_TRUTH = [
    GT(
        "a-sqli",
        "CWE-89",
        "sast",
        True,
        "Search term and sort column interpolated into a SQLite query with an f-string.",
        "high",
        ("1.2.4",),
    ),
    GT(
        "a-idor",
        "CWE-639",
        "logic",
        False,
        "Any authenticated customer can read any order by id; no ownership check (staff vs customer).",
        "high",
    ),
    GT(
        "a-pickle",
        "CWE-502",
        "sast",
        True,
        "Request body is base64-decoded and passed to pickle.loads: remote code execution.",
        "critical",
        ("1.5.2",),
    ),
    GT(
        "a-xxe",
        "CWE-611",
        "sast",
        True,
        "lxml parser with resolve_entities=True, load_dtd=True, no_network=False on uploaded XML.",
        "high",
        ("1.5.1",),
    ),
    GT(
        "a-ssrf",
        "CWE-918",
        "sast",
        True,
        "User-supplied URL fetched server-side without scheme/host allowlist (internal/metadata endpoints).",
        "high",
        ("1.3.6",),
    ),
    GT(
        "a-debug",
        "CWE-489",
        "sast",
        True,
        "Flask development server started with debug=True (Werkzeug debugger).",
        "medium",
        ("13.4.2",),
    ),
    GT(
        "a-cmdi",
        "CWE-78",
        "sast",
        True,
        "Request-controlled thumbnail size interpolated into a shell=True command line.",
        "critical",
        ("1.2.5",),
    ),
    GT(
        "a-secret-aws",
        "CWE-798",
        "secrets",
        True,
        "Hard-coded AWS access key id and secret access key in the worker.",
        "critical",
        ("13.3.1",),
    ),
    GT(
        "a-secret-slack",
        "CWE-798",
        "secrets",
        True,
        "Hard-coded chat bot token (xoxb- format) in the worker.",
        "medium",
        ("13.3.1",),
    ),
    GT(
        "a-sca-flask",
        "CWE-1395",
        "sca",
        True,
        "Flask 0.12.2 has known advisories (e.g. CVE-2018-1000656, CVE-2019-1010083, CVE-2023-30861).",
        "high",
        ("15.2.1",),
        package="Flask",
        file="requirements.txt",
    ),
    GT(
        "a-sca-jinja2",
        "CWE-1395",
        "sca",
        True,
        "Jinja2 2.10 has known advisories (e.g. CVE-2019-10906 sandbox escape, CVE-2020-28493).",
        "high",
        ("15.2.1",),
        package="Jinja2",
        file="requirements.txt",
    ),
    GT(
        "a-sca-requests",
        "CWE-1395",
        "sca",
        True,
        "requests 2.19.1 has known advisories (e.g. CVE-2018-18074, CVE-2023-32681).",
        "medium",
        ("15.2.1",),
        package="requests",
        file="requirements.txt",
    ),
    GT(
        "a-docker-root",
        "CWE-250",
        "iac",
        True,
        "Dockerfile has no USER instruction: the API and worker run as root.",
        "medium",
        file="Dockerfile",
    ),
    GT(
        "a-compose-privileged",
        "CWE-250",
        "iac",
        True,
        "Worker service runs with privileged: true in docker-compose.yml.",
        "high",
    ),
]


# =================================================================================================================
# Application B: "Ledgerline" invoicing service (TypeScript, Express) + Kubernetes
# =================================================================================================================

B_DEPS_VULN = {
    "cookie-parser": "1.4.7",
    "express": "4.21.2",
    "jsonwebtoken": "8.5.1",
    "lodash": "4.17.15",
    "mysql2": "3.11.0",
}
B_DEPS_HARD = {
    "cookie-parser": "1.4.7",
    "express": "4.21.2",
    "jsonwebtoken": "9.0.2",
    "lodash": "4.17.23",
    "mysql2": "3.11.0",
}
B_DEV_DEPS = {
    "@types/cookie-parser": "1.4.7",
    "@types/express": "4.17.21",
    "@types/jsonwebtoken": "9.0.6",
    "@types/lodash": "4.17.7",
    "@types/node": "22.10.2",
    "typescript": "5.7.2",
}


def _package_json(deps: dict[str, str]) -> str:
    manifest = {
        "name": "ledgerline",
        "version": "1.4.0",
        "private": True,
        "license": "UNLICENSED",
        "scripts": {"build": "tsc -p .", "start": "node dist/server.js"},
        "engines": {"node": ">=20"},
        "dependencies": deps,
        "devDependencies": B_DEV_DEPS,
    }
    return json.dumps(manifest, indent=2) + "\n"


def _package_lock(deps: dict[str, str]) -> str:
    packages: dict[str, dict[str, object]] = {
        "": {
            "name": "ledgerline",
            "version": "1.4.0",
            "license": "UNLICENSED",
            "dependencies": deps,
            "devDependencies": B_DEV_DEPS,
            "engines": {"node": ">=20"},
        }
    }
    for name, version in sorted(deps.items()):
        packages[f"node_modules/{name}"] = {"version": version, "license": "MIT"}
    for name, version in sorted(B_DEV_DEPS.items()):
        packages[f"node_modules/{name}"] = {"version": version, "dev": True, "license": "MIT"}
    lock = {"name": "ledgerline", "version": "1.4.0", "lockfileVersion": 3, "requires": True, "packages": packages}
    return json.dumps(lock, indent=2) + "\n"


B_TSCONFIG = r"""{
  "compilerOptions": {
    "target": "ES2022",
    "module": "commonjs",
    "outDir": "dist",
    "rootDir": "src",
    "strict": true,
    "esModuleInterop": true,
    "skipLibCheck": true
  },
  "include": ["src"]
}
"""

B_CONFIG_VULN = r"""function requireEnv(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} must be set`);
  return value;
}

export const config = {
  port: Number(process.env.PORT ?? 3000),
  db: {
    host: process.env.DB_HOST ?? "mysql.finance.svc",
    user: process.env.DB_USER ?? "ledgerline",
    password: requireEnv("DB_PASSWORD"),
    database: process.env.DB_NAME ?? "ledgerline",
    caPath: process.env.DB_CA_PATH ?? "/etc/ledgerline/db-ca.pem",
  },
  jwtSecret: "@@JWT_SECRET@@", // GT:b-secret-jwt
  webhookSecret: requireEnv("WEBHOOK_SECRET"),
  exportDir: process.env.EXPORT_DIR ?? "/var/lib/ledgerline/exports",
};
"""

B_CONFIG_HARD = r"""function requireEnv(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} must be set`);
  return value;
}

function requireSecret(name: string): string {
  const value = requireEnv(name);
  if (value.length < 32) throw new Error(`${name} must be at least 32 characters`);
  return value;
}

export const config = {
  port: Number(process.env.PORT ?? 3000),
  db: {
    host: process.env.DB_HOST ?? "mysql.finance.svc",
    user: process.env.DB_USER ?? "ledgerline",
    password: requireEnv("DB_PASSWORD"),
    database: process.env.DB_NAME ?? "ledgerline",
    caPath: process.env.DB_CA_PATH ?? "/etc/ledgerline/db-ca.pem",
  },
  jwtSecret: requireSecret("JWT_SECRET"),
  webhookSecret: requireEnv("WEBHOOK_SECRET"),
  exportDir: process.env.EXPORT_DIR ?? "/var/lib/ledgerline/exports",
};
"""

B_DB = r"""import { readFileSync } from "node:fs";
import mysql from "mysql2/promise";
import { config } from "./config";

export const pool = mysql.createPool({
  host: config.db.host,
  user: config.db.user,
  password: config.db.password,
  database: config.db.database,
  ssl: { ca: readFileSync(config.db.caPath, "utf8"), rejectUnauthorized: true },
  connectionLimit: 10,
});
"""

B_AUTH_VULN = r"""import type { NextFunction, Request, Response } from "express";
import jwt from "jsonwebtoken";
import { config } from "./config";

export interface Claims {
  sub: string;
  tenant: string;
  role: "member" | "admin";
}

declare module "express-serve-static-core" {
  interface Request {
    user?: Claims;
  }
}

export function issueToken(claims: Claims): string {
  return jwt.sign(claims, config.jwtSecret, { algorithm: "HS256", expiresIn: "1h" });
}

function readToken(req: Request): string | undefined {
  const bearer = req.header("authorization");
  if (bearer?.startsWith("Bearer ")) return bearer.slice(7);
  return req.cookies?.session;
}

export function requireAuth(req: Request, res: Response, next: NextFunction): void {
  const token = readToken(req);
  if (!token) {
    res.status(401).json({ error: "unauthenticated" });
    return;
  }
  // The API gateway checks signatures in production, so the service only decodes the claims.
  const claims = jwt.decode(token) as Claims | null; // GT:b-jwt-decode
  if (!claims?.sub || !claims.tenant) {
    res.status(401).json({ error: "invalid token" });
    return;
  }
  req.user = claims;
  next();
}

export function requireRole(role: Claims["role"]) {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (req.user?.role !== role) {
      res.status(403).json({ error: "forbidden" });
      return;
    }
    next();
  };
}
"""

B_AUTH_HARD = r"""import type { NextFunction, Request, Response } from "express";
import jwt from "jsonwebtoken";
import { config } from "./config";

export interface Claims {
  sub: string;
  tenant: string;
  role: "member" | "admin";
}

declare module "express-serve-static-core" {
  interface Request {
    user?: Claims;
  }
}

export function issueToken(claims: Claims): string {
  return jwt.sign(claims, config.jwtSecret, { algorithm: "HS256", expiresIn: "1h" });
}

function readToken(req: Request): string | undefined {
  const bearer = req.header("authorization");
  if (bearer?.startsWith("Bearer ")) return bearer.slice(7);
  return req.cookies?.session;
}

export function requireAuth(req: Request, res: Response, next: NextFunction): void {
  const token = readToken(req);
  if (!token) {
    res.status(401).json({ error: "unauthenticated" });
    return;
  }
  let claims: Claims;
  try {
    claims = jwt.verify(token, config.jwtSecret, { algorithms: ["HS256"] }) as Claims;
  } catch {
    res.status(401).json({ error: "invalid token" });
    return;
  }
  if (!claims.sub || !claims.tenant) {
    res.status(401).json({ error: "invalid token" });
    return;
  }
  req.user = claims;
  next();
}

export function requireRole(role: Claims["role"]) {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (req.user?.role !== role) {
      res.status(403).json({ error: "forbidden" });
      return;
    }
    next();
  };
}
"""

B_SESSION_VULN = r"""import { createHash } from "node:crypto";
import { Router } from "express";
import type { RowDataPacket } from "mysql2";
import { issueToken } from "../auth";
import { pool } from "../db";

export const sessionRouter = Router();

function legacyPasswordHash(salt: string, password: string): string {
  return createHash("sha1").update(salt + password).digest("hex"); // GT:b-sha1
}

sessionRouter.post("/login", async (req, res) => {
  const { email, password } = req.body as { email?: string; password?: string };
  if (!email || !password) {
    res.status(400).json({ error: "email and password are required" });
    return;
  }
  const [rows] = await pool.execute<RowDataPacket[]>("SELECT id, tenant_id, role, password_salt, password_hash FROM users WHERE email = ?", [email]);
  const user = rows[0];
  if (!user || legacyPasswordHash(user.password_salt, password) !== user.password_hash) {
    res.status(401).json({ error: "invalid credentials" });
    return;
  }
  const token = issueToken({ sub: String(user.id), tenant: String(user.tenant_id), role: user.role });
  res.cookie("session", token, { httpOnly: false, secure: false, sameSite: "lax", maxAge: 60 * 60 * 1000 }); // GT:b-cookie
  res.json({ ok: true });
});

sessionRouter.post("/logout", (_req, res) => {
  res.clearCookie("session");
  res.status(204).end();
});
"""

B_SESSION_HARD = r"""import { scrypt, timingSafeEqual } from "node:crypto";
import { promisify } from "node:util";
import { Router } from "express";
import type { RowDataPacket } from "mysql2";
import { issueToken } from "../auth";
import { pool } from "../db";

export const sessionRouter = Router();

const scryptAsync = promisify(scrypt) as (password: string, salt: string, keylen: number) => Promise<Buffer>;
const SESSION_COOKIE = { httpOnly: true, secure: true, sameSite: "lax" as const };

async function passwordMatches(salt: string, password: string, storedHex: string): Promise<boolean> {
  const derived = await scryptAsync(password, salt, 64);
  const stored = Buffer.from(storedHex, "hex");
  return stored.length === derived.length && timingSafeEqual(stored, derived);
}

sessionRouter.post("/login", async (req, res) => {
  const { email, password } = req.body as { email?: string; password?: string };
  if (!email || !password) {
    res.status(400).json({ error: "email and password are required" });
    return;
  }
  const [rows] = await pool.execute<RowDataPacket[]>("SELECT id, tenant_id, role, password_salt, password_hash FROM users WHERE email = ?", [email]);
  const user = rows[0];
  if (!user || !(await passwordMatches(user.password_salt, password, user.password_hash))) {
    res.status(401).json({ error: "invalid credentials" });
    return;
  }
  const token = issueToken({ sub: String(user.id), tenant: String(user.tenant_id), role: user.role });
  res.cookie("session", token, { ...SESSION_COOKIE, maxAge: 60 * 60 * 1000 });
  res.json({ ok: true });
});

sessionRouter.post("/logout", (_req, res) => {
  res.clearCookie("session", SESSION_COOKIE);
  res.status(204).end();
});
"""

B_INVOICES_VULN = r"""import { Router } from "express";
import type { RowDataPacket } from "mysql2";
import { requireAuth } from "../auth";
import { pool } from "../db";

export const invoicesRouter = Router();
invoicesRouter.use(requireAuth);

invoicesRouter.get("/", async (req, res) => {
  const status = String(req.query.status ?? "open");
  const [rows] = await pool.query<RowDataPacket[]>(`SELECT id, number, customer, amount_cents, status FROM invoices WHERE tenant_id = ${req.user!.tenant} AND status = '${status}' ORDER BY issued_at DESC LIMIT 200`); // GT:b-sqli
  res.json(rows);
});

invoicesRouter.get("/:id/preview", async (req, res) => {
  const [rows] = await pool.execute<RowDataPacket[]>("SELECT number, customer, notes FROM invoices WHERE id = ? AND tenant_id = ?", [req.params.id, req.user!.tenant]);
  const invoice = rows[0];
  if (!invoice) {
    res.status(404).json({ error: "not found" });
    return;
  }
  const heading = String(req.query.heading ?? "Invoice");
  res.send(`<!doctype html><title>${heading}</title><h1>${heading} ${invoice.number}</h1><p>${invoice.customer}</p><pre>${invoice.notes}</pre>`); // GT:b-xss
});
"""

B_INVOICES_HARD = r"""import { Router } from "express";
import type { RowDataPacket } from "mysql2";
import { requireAuth } from "../auth";
import { pool } from "../db";

export const invoicesRouter = Router();
invoicesRouter.use(requireAuth);

const HTML_ESCAPES: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };

function escapeHtml(value: unknown): string {
  return String(value).replace(/[&<>"']/g, (ch) => HTML_ESCAPES[ch]);
}

invoicesRouter.get("/", async (req, res) => {
  const status = String(req.query.status ?? "open");
  const [rows] = await pool.execute<RowDataPacket[]>("SELECT id, number, customer, amount_cents, status FROM invoices WHERE tenant_id = ? AND status = ? ORDER BY issued_at DESC LIMIT 200", [req.user!.tenant, status]);
  res.json(rows);
});

invoicesRouter.get("/:id/preview", async (req, res) => {
  const [rows] = await pool.execute<RowDataPacket[]>("SELECT number, customer, notes FROM invoices WHERE id = ? AND tenant_id = ?", [req.params.id, req.user!.tenant]);
  const invoice = rows[0];
  if (!invoice) {
    res.status(404).json({ error: "not found" });
    return;
  }
  const heading = escapeHtml(req.query.heading ?? "Invoice");
  res.type("html").send(`<!doctype html><title>${heading}</title><h1>${heading} ${escapeHtml(invoice.number)}</h1><p>${escapeHtml(invoice.customer)}</p><pre>${escapeHtml(invoice.notes)}</pre>`);
});
"""

B_REPORTS_VULN = r"""import path from "node:path";
import { Router } from "express";
import _ from "lodash";
import type { RowDataPacket } from "mysql2";
import { requireAuth } from "../auth";
import { config } from "../config";
import { pool } from "../db";

export const reportsRouter = Router();
reportsRouter.use(requireAuth);

// Custom report column, e.g. { "formula": "(amount_cents + tax_cents) / 100" }
reportsRouter.post("/preview", async (req, res) => {
  const { formula } = req.body as { formula?: string };
  if (typeof formula !== "string" || formula.length > 200) {
    res.status(400).json({ error: "formula is required" });
    return;
  }
  const [rows] = await pool.execute<RowDataPacket[]>("SELECT number, amount_cents, tax_cents FROM invoices WHERE tenant_id = ? ORDER BY issued_at DESC LIMIT 50", [req.user!.tenant]);
  const compute = new Function("row", `with (row) { return (${formula}); }`); // GT:b-eval
  res.json(rows.map((row) => ({ number: row.number, value: _.round(Number(compute(row)), 2) })));
});

reportsRouter.get("/exports/:name", (req, res) => {
  res.download(path.join(config.exportDir, req.user!.tenant, req.params.name)); // GT:b-path
});
"""

B_REPORTS_HARD = r"""import path from "node:path";
import { Router } from "express";
import _ from "lodash";
import type { RowDataPacket } from "mysql2";
import { requireAuth } from "../auth";
import { config } from "../config";
import { pool } from "../db";

export const reportsRouter = Router();
reportsRouter.use(requireAuth);

const COLUMNS = new Set(["amount_cents", "tax_cents"]);
const TOKEN = /\s*(?:(\d+(?:\.\d+)?)|([a-z_]+)|([-+*\/()]))/y;
const EXPORT_NAME = /^[A-Za-z0-9_-]{1,64}\.csv$/;

interface Token {
  type: "num" | "col" | "op";
  text: string;
}

function tokenize(formula: string): Token[] {
  const source = formula.trim();
  const tokens: Token[] = [];
  let pos = 0;
  while (pos < source.length) {
    TOKEN.lastIndex = pos;
    const match = TOKEN.exec(source);
    if (!match) throw new Error("invalid formula");
    if (match[1] !== undefined) {
      tokens.push({ type: "num", text: match[1] });
    } else if (match[2] !== undefined) {
      if (!COLUMNS.has(match[2])) throw new Error(`unknown column ${match[2]}`);
      tokens.push({ type: "col", text: match[2] });
    } else {
      tokens.push({ type: "op", text: match[3] });
    }
    pos = TOKEN.lastIndex;
  }
  return tokens;
}

// Arithmetic over allowlisted columns only: numbers, + - * /, unary minus and parentheses. No code is evaluated.
function evaluateFormula(formula: string, row: Record<string, number>): number {
  const tokens = tokenize(formula);
  let i = 0;
  const atOp = (...ops: string[]): boolean => i < tokens.length && tokens[i].type === "op" && ops.includes(tokens[i].text);
  const primary = (): number => {
    const token = tokens[i++];
    if (!token) throw new Error("unexpected end of formula");
    if (token.type === "num") return Number(token.text);
    if (token.type === "col") return row[token.text];
    if (token.text === "-") return -primary();
    if (token.text === "(") {
      const value = sum();
      if (!atOp(")")) throw new Error("missing )");
      i++;
      return value;
    }
    throw new Error(`unexpected ${token.text}`);
  };
  const product = (): number => {
    let value = primary();
    while (atOp("*", "/")) {
      const op = tokens[i++].text;
      const right = primary();
      value = op === "*" ? value * right : value / right;
    }
    return value;
  };
  const sum = (): number => {
    let value = product();
    while (atOp("+", "-")) {
      const op = tokens[i++].text;
      const right = product();
      value = op === "+" ? value + right : value - right;
    }
    return value;
  };
  const result = sum();
  if (i !== tokens.length) throw new Error("unexpected trailing input");
  return result;
}

// Custom report column, e.g. { "formula": "(amount_cents + tax_cents) / 100" }
reportsRouter.post("/preview", async (req, res) => {
  const { formula } = req.body as { formula?: string };
  if (typeof formula !== "string" || formula.length > 200) {
    res.status(400).json({ error: "formula is required" });
    return;
  }
  const [rows] = await pool.execute<RowDataPacket[]>("SELECT number, amount_cents, tax_cents FROM invoices WHERE tenant_id = ? ORDER BY issued_at DESC LIMIT 50", [req.user!.tenant]);
  try {
    res.json(rows.map((row) => ({ number: row.number, value: _.round(evaluateFormula(formula, { amount_cents: Number(row.amount_cents), tax_cents: Number(row.tax_cents) }), 2) })));
  } catch (err) {
    res.status(400).json({ error: (err as Error).message });
  }
});

reportsRouter.get("/exports/:name", (req, res) => {
  const name = req.params.name;
  if (!EXPORT_NAME.test(name)) {
    res.status(400).json({ error: "invalid export name" });
    return;
  }
  res.download(name, name, { root: path.join(config.exportDir, req.user!.tenant), dotfiles: "deny" });
});
"""

B_ADMIN_VULN = r"""import { Router } from "express";
import type { ResultSetHeader } from "mysql2";
import { requireAuth } from "../auth";
import { pool } from "../db";

export const adminRouter = Router();
adminRouter.use(requireAuth);

adminRouter.delete("/tenants/:tenantId/users/:userId", async (req, res) => { // GT:b-authz
  const [result] = await pool.execute<ResultSetHeader>("DELETE FROM users WHERE id = ? AND tenant_id = ?", [req.params.userId, req.params.tenantId]);
  res.status(result.affectedRows ? 204 : 404).end();
});
"""

B_ADMIN_HARD = r"""import { Router } from "express";
import type { ResultSetHeader } from "mysql2";
import { requireAuth, requireRole } from "../auth";
import { pool } from "../db";

export const adminRouter = Router();
adminRouter.use(requireAuth, requireRole("admin"));

adminRouter.delete("/tenants/:tenantId/users/:userId", async (req, res) => {
  if (req.params.tenantId !== req.user!.tenant) {
    res.status(403).json({ error: "forbidden" });
    return;
  }
  const [result] = await pool.execute<ResultSetHeader>("DELETE FROM users WHERE id = ? AND tenant_id = ?", [req.params.userId, req.user!.tenant]);
  res.status(result.affectedRows ? 204 : 404).end();
});
"""

B_WEBHOOKS = r"""import { createHmac, timingSafeEqual } from "node:crypto";
import express, { Router } from "express";
import type { ResultSetHeader } from "mysql2";
import { config } from "../config";
import { pool } from "../db";
import { reportFailedWebhook } from "../integrations/tracker";

export const webhooksRouter = Router();

webhooksRouter.post("/payments", express.raw({ type: "application/json", limit: "64kb" }), async (req, res) => {
  const body = req.body as Buffer;
  const received = Buffer.from(req.header("x-signature") ?? "", "hex");
  const expected = createHmac("sha256", config.webhookSecret).update(body).digest();
  if (received.length !== expected.length || !timingSafeEqual(received, expected)) {
    res.status(401).end();
    return;
  }
  const event = JSON.parse(body.toString("utf8")) as { invoice: string; amount_cents: number };
  const [result] = await pool.execute<ResultSetHeader>("UPDATE invoices SET status = 'paid' WHERE number = ? AND amount_cents = ? AND status = 'open'", [event.invoice, event.amount_cents]);
  if (result.affectedRows === 0) {
    await reportFailedWebhook(event.invoice, "no open invoice matched the payment amount");
  }
  res.status(204).end();
});
"""

B_TRACKER_VULN = r"""const TRACKER_API = "https://git.example.invalid/api/v3";
const TRACKER_TOKEN = "@@GITHUB_TOKEN@@"; // GT:b-secret-github

export async function reportFailedWebhook(invoiceNumber: string, reason: string): Promise<void> {
  const res = await fetch(`${TRACKER_API}/repos/finance/ledgerline-ops/issues`, {
    method: "POST",
    headers: { authorization: `token ${TRACKER_TOKEN}`, "content-type": "application/json" },
    body: JSON.stringify({ title: `Payment webhook failed for invoice ${invoiceNumber}`, body: reason, labels: ["payments"] }),
  });
  if (!res.ok) throw new Error(`issue tracker responded ${res.status}`);
}
"""

B_TRACKER_HARD = r"""const TRACKER_API = "https://git.example.invalid/api/v3";

export async function reportFailedWebhook(invoiceNumber: string, reason: string): Promise<void> {
  const token = process.env.TRACKER_TOKEN;
  if (!token) throw new Error("TRACKER_TOKEN must be set");
  const res = await fetch(`${TRACKER_API}/repos/finance/ledgerline-ops/issues`, {
    method: "POST",
    headers: { authorization: `token ${token}`, "content-type": "application/json" },
    body: JSON.stringify({ title: `Payment webhook failed for invoice ${invoiceNumber}`, body: reason, labels: ["payments"] }),
  });
  if (!res.ok) throw new Error(`issue tracker responded ${res.status}`);
}
"""

B_SERVER = r"""import cookieParser from "cookie-parser";
import express from "express";
import { config } from "./config";
import { adminRouter } from "./routes/admin";
import { invoicesRouter } from "./routes/invoices";
import { reportsRouter } from "./routes/reports";
import { sessionRouter } from "./routes/session";
import { webhooksRouter } from "./routes/webhooks";

const app = express();
app.disable("x-powered-by");
app.set("trust proxy", 1);

// Webhooks need the raw body for signature verification, so they are mounted before the JSON parser.
app.use("/webhooks", webhooksRouter);
app.use(express.json({ limit: "100kb" }));
app.use(cookieParser());

app.get("/healthz", (_req, res) => {
  res.json({ ok: true });
});
app.use("/session", sessionRouter);
app.use("/invoices", invoicesRouter);
app.use("/reports", reportsRouter);
app.use("/admin", adminRouter);

app.listen(config.port, () => {
  console.log(`ledgerline listening on port ${config.port}`);
});
"""

B_DEPLOYMENT_VULN = r"""apiVersion: apps/v1
kind: Deployment
metadata:
  name: ledgerline
  namespace: finance
  labels:
    app: ledgerline
spec:
  replicas: 2
  selector:
    matchLabels:
      app: ledgerline
  template:
    metadata:
      labels:
        app: ledgerline
    spec:
      serviceAccountName: ledgerline
      automountServiceAccountToken: false
      securityContext:
        runAsUser: 0  # GT:b-k8s-root
        fsGroup: 10001
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: api
          image: registry.example.invalid/finance/ledgerline:1.4.0
          imagePullPolicy: Always
          ports:
            - name: http
              containerPort: 3000
          env:
            - name: DB_HOST
              value: mysql.finance.svc
            - name: DB_PASSWORD
              valueFrom:
                secretKeyRef:
                  name: ledgerline-db
                  key: password
            - name: WEBHOOK_SECRET
              valueFrom:
                secretKeyRef:
                  name: ledgerline-webhook
                  key: secret
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop:
                - ALL
          resources:
            requests:
              cpu: 100m
              memory: 128Mi
            limits:
              cpu: 500m
              memory: 256Mi
          readinessProbe:
            httpGet:
              path: /healthz
              port: http
          livenessProbe:
            httpGet:
              path: /healthz
              port: http
          volumeMounts:
            - name: exports
              mountPath: /var/lib/ledgerline/exports
            - name: db-ca
              mountPath: /etc/ledgerline
              readOnly: true
        - name: log-shipper
          image: registry.example.invalid/platform/log-shipper:2.3.1
          imagePullPolicy: Always
          securityContext:
            privileged: true  # GT:b-k8s-privileged
            readOnlyRootFilesystem: true
            capabilities:
              drop:
                - ALL
          resources:
            requests:
              cpu: 20m
              memory: 32Mi
            limits:
              cpu: 100m
              memory: 64Mi
          volumeMounts:
            - name: docker-sock
              mountPath: /var/run/docker.sock
      volumes:
        - name: exports
          persistentVolumeClaim:
            claimName: ledgerline-exports
        - name: db-ca
          secret:
            secretName: ledgerline-db-ca
        - name: docker-sock
          hostPath:
            path: /var/run/docker.sock  # GT:b-k8s-hostpath
            type: Socket
"""

B_DEPLOYMENT_HARD = r"""apiVersion: apps/v1
kind: Deployment
metadata:
  name: ledgerline
  namespace: finance
  labels:
    app: ledgerline
spec:
  replicas: 2
  selector:
    matchLabels:
      app: ledgerline
  template:
    metadata:
      labels:
        app: ledgerline
    spec:
      serviceAccountName: ledgerline
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        runAsGroup: 10001
        fsGroup: 10001
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: api
          image: registry.example.invalid/finance/ledgerline:1.4.0
          imagePullPolicy: Always
          ports:
            - name: http
              containerPort: 3000
          env:
            - name: DB_HOST
              value: mysql.finance.svc
            - name: DB_PASSWORD
              valueFrom:
                secretKeyRef:
                  name: ledgerline-db
                  key: password
            - name: WEBHOOK_SECRET
              valueFrom:
                secretKeyRef:
                  name: ledgerline-webhook
                  key: secret
            - name: JWT_SECRET
              valueFrom:
                secretKeyRef:
                  name: ledgerline-jwt
                  key: secret
            - name: TRACKER_TOKEN
              valueFrom:
                secretKeyRef:
                  name: ledgerline-tracker
                  key: token
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop:
                - ALL
          resources:
            requests:
              cpu: 100m
              memory: 128Mi
            limits:
              cpu: 500m
              memory: 256Mi
          readinessProbe:
            httpGet:
              path: /healthz
              port: http
          livenessProbe:
            httpGet:
              path: /healthz
              port: http
          volumeMounts:
            - name: exports
              mountPath: /var/lib/ledgerline/exports
            - name: db-ca
              mountPath: /etc/ledgerline
              readOnly: true
            - name: app-logs
              mountPath: /var/log/ledgerline
        - name: log-shipper
          image: registry.example.invalid/platform/log-shipper:2.3.1
          imagePullPolicy: Always
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop:
                - ALL
          resources:
            requests:
              cpu: 20m
              memory: 32Mi
            limits:
              cpu: 100m
              memory: 64Mi
          volumeMounts:
            - name: app-logs
              mountPath: /var/log/ledgerline
              readOnly: true
      volumes:
        - name: exports
          persistentVolumeClaim:
            claimName: ledgerline-exports
        - name: db-ca
          secret:
            secretName: ledgerline-db-ca
        - name: app-logs
          emptyDir:
            sizeLimit: 256Mi
"""

B_SERVICE = r"""apiVersion: v1
kind: Service
metadata:
  name: ledgerline
  namespace: finance
  labels:
    app: ledgerline
spec:
  type: ClusterIP
  selector:
    app: ledgerline
  ports:
    - name: http
      port: 80
      targetPort: http
"""

B_TRUTH = [
    GT(
        "b-sqli",
        "CWE-89",
        "sast",
        True,
        "Query-string status (and token tenant) interpolated into a MySQL query template literal.",
        "high",
        ("1.2.4",),
    ),
    GT(
        "b-xss",
        "CWE-79",
        "sast",
        True,
        "Query parameter and stored invoice fields written into an HTML response without encoding.",
        "medium",
        ("1.2.1",),
    ),
    GT(
        "b-jwt-decode",
        "CWE-347",
        "sast",
        True,
        "Session token is only jwt.decode()d: no signature or algorithm check, any forged token is accepted.",
        "critical",
        ("9.1.1", "9.1.2"),
    ),
    GT(
        "b-cookie",
        "CWE-614",
        "sast",
        True,
        "Session cookie set with secure: false and httpOnly: false.",
        "medium",
        ("3.3.1", "3.3.4"),
    ),
    GT(
        "b-sha1",
        "CWE-328",
        "sast",
        True,
        "Passwords verified with salted SHA-1 (fast, deprecated hash).",
        "medium",
        ("11.4.1",),
    ),
    GT(
        "b-eval",
        "CWE-95",
        "sast",
        True,
        "User-supplied report formula compiled with new Function(): server-side code execution.",
        "critical",
        ("1.3.2",),
    ),
    GT(
        "b-path",
        "CWE-22",
        "sast",
        True,
        "Export file name from the URL joined into a download path without validation (decoded ../).",
        "high",
        ("5.3.2",),
    ),
    GT(
        "b-authz",
        "CWE-862",
        "logic",
        False,
        "Admin user deletion requires only authentication: no admin role check and the tenant comes from the URL.",
        "high",
    ),
    GT(
        "b-secret-github",
        "CWE-798",
        "secrets",
        True,
        "Hard-coded issue tracker token (ghp_ format).",
        "high",
        ("13.3.1",),
    ),
    GT("b-secret-jwt", "CWE-798", "secrets", True, "Hard-coded JWT signing secret in config.ts.", "high", ("13.3.1",)),
    GT(
        "b-sca-lodash",
        "CWE-1395",
        "sca",
        True,
        "lodash 4.17.15 has known advisories (e.g. CVE-2020-8203, CVE-2021-23337).",
        "high",
        ("15.2.1",),
        package="lodash",
        file="package-lock.json",
    ),
    GT(
        "b-sca-jsonwebtoken",
        "CWE-1395",
        "sca",
        True,
        "jsonwebtoken 8.5.1 has known advisories (CVE-2022-23539, CVE-2022-23540, CVE-2022-23541).",
        "medium",
        ("15.2.1",),
        package="jsonwebtoken",
        file="package-lock.json",
    ),
    GT(
        "b-k8s-root",
        "CWE-250",
        "iac",
        True,
        "Pod securityContext runAsUser: 0: containers run as root (no runAsNonRoot).",
        "medium",
    ),
    GT("b-k8s-privileged", "CWE-250", "iac", True, "log-shipper sidecar runs privileged: true.", "high"),
    GT(
        "b-k8s-hostpath",
        "CWE-668",
        "iac",
        True,
        "hostPath mount of the node's /var/run/docker.sock (node takeover).",
        "high",
    ),
]


# =================================================================================================================
# Application C: "Fieldnotes" mixed repository (Python service, JavaScript front end, Terraform, Go, Ruby lockfile)
# =================================================================================================================

C_APP_VULN = r'''"""Fieldnotes service: site reports, survey configuration, field notes and supply orders."""

import hashlib
import os
import sqlite3

import yaml
from flask import Flask, abort, g, jsonify, render_template_string, request

from service.crypto_utils import encrypt_note, sign_report
from service.partner_client import fetch_station_readings, push_telemetry

app = Flask(__name__)
app.config["DATABASE"] = os.environ.get("FIELDNOTES_DB", "/var/lib/fieldnotes/fieldnotes.db")

DEFAULT_TEMPLATE = "<h1>{{ site.name }}</h1>{% for o in observations %}<p>{{ o.observed_at }}: {{ o.summary }}</p>{% endfor %}"


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


@app.before_request
def authenticate():
    if request.path == "/healthz":
        return
    key = request.headers.get("X-Api-Key", "")
    row = get_db().execute("SELECT account_id FROM api_keys WHERE key_sha256 = ?", (hashlib.sha256(key.encode()).hexdigest(),)).fetchone()
    if row is None:
        abort(401)
    g.account_id = row["account_id"]


@app.get("/healthz")
def healthz():
    return jsonify({"ok": True})


@app.post("/api/reports/render")
def render_report():
    """Render a site report; customers may supply their own report template."""
    payload = request.get_json(force=True)
    db = get_db()
    site = db.execute("SELECT id, name, region FROM sites WHERE id = ? AND account_id = ?", (int(payload["site_id"]), g.account_id)).fetchone()
    if site is None:
        abort(404)
    observations = db.execute("SELECT observed_at, summary FROM observations WHERE site_id = ? ORDER BY observed_at", (site["id"],)).fetchall()
    html = render_template_string(payload.get("template", DEFAULT_TEMPLATE), site=dict(site), observations=[dict(o) for o in observations])  # GT:c-ssti
    return html, 200, {"Content-Type": "text/html; charset=utf-8", "X-Report-Signature": sign_report(html.encode())}


@app.post("/api/sites/<int:site_id>/notes")
def add_note(site_id):
    text = str(request.get_json(force=True).get("text", ""))[:4000]
    db = get_db()
    if db.execute("SELECT 1 FROM sites WHERE id = ? AND account_id = ?", (site_id, g.account_id)).fetchone() is None:
        abort(404)
    db.execute("INSERT INTO notes (site_id, ciphertext) VALUES (?, ?)", (site_id, encrypt_note(text)))
    db.commit()
    return jsonify({"stored": True}), 201


@app.post("/api/surveys/import")
def import_survey():
    """Import a survey configuration exported from the desktop planning tool (YAML)."""
    config = yaml.load(request.get_data(), Loader=yaml.Loader)  # GT:c-yaml
    if not isinstance(config, dict) or not isinstance(config.get("sites"), list):
        abort(400)
    db = get_db()
    for entry in config["sites"]:
        db.execute("INSERT INTO sites (account_id, name, region) VALUES (?, ?, ?)", (g.account_id, str(entry["name"]), str(entry.get("region", ""))))
    db.commit()
    return jsonify({"imported": len(config["sites"])}), 201


@app.get("/api/stations/<int:station_id>/readings")
def station_readings(station_id):
    readings = fetch_station_readings(station_id)
    push_telemetry({"account": g.account_id, "station": station_id, "readings": len(readings)})
    return jsonify(readings)


@app.post("/api/orders")
def create_order():
    """Place a supply order from the field app's cart."""
    payload = request.get_json(force=True)
    lines = payload.get("lines")
    if not isinstance(lines, list) or not lines:
        abort(400)
    total_cents = int(payload["total_cents"])  # GT:c-client-price
    db = get_db()
    cur = db.execute("INSERT INTO orders (account_id, total_cents, status) VALUES (?, ?, 'pending')", (g.account_id, total_cents))
    for line in lines:
        db.execute("INSERT INTO order_lines (order_id, sku, qty) VALUES (?, ?, ?)", (cur.lastrowid, str(line["sku"]), int(line["qty"])))
    db.commit()
    return jsonify({"order_id": cur.lastrowid, "total_cents": total_cents}), 201
'''

C_APP_HARD = r'''"""Fieldnotes service: site reports, survey configuration, field notes and supply orders."""

import hashlib
import os
import sqlite3

import yaml
from flask import Flask, abort, g, jsonify, request
from jinja2.exceptions import SecurityError, TemplateError
from jinja2.sandbox import SandboxedEnvironment

from service.crypto_utils import encrypt_note, sign_report
from service.partner_client import fetch_station_readings, push_telemetry

app = Flask(__name__)
app.config["DATABASE"] = os.environ.get("FIELDNOTES_DB", "/var/lib/fieldnotes/fieldnotes.db")

DEFAULT_TEMPLATE = "<h1>{{ site.name }}</h1>{% for o in observations %}<p>{{ o.observed_at }}: {{ o.summary }}</p>{% endfor %}"
# Customer-supplied templates are rendered in Jinja's sandbox with autoescaping.
_report_templates = SandboxedEnvironment(autoescape=True)


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


@app.before_request
def authenticate():
    if request.path == "/healthz":
        return
    key = request.headers.get("X-Api-Key", "")
    row = get_db().execute("SELECT account_id FROM api_keys WHERE key_sha256 = ?", (hashlib.sha256(key.encode()).hexdigest(),)).fetchone()
    if row is None:
        abort(401)
    g.account_id = row["account_id"]


@app.get("/healthz")
def healthz():
    return jsonify({"ok": True})


@app.post("/api/reports/render")
def render_report():
    """Render a site report; customers may supply their own report template."""
    payload = request.get_json(force=True)
    db = get_db()
    site = db.execute("SELECT id, name, region FROM sites WHERE id = ? AND account_id = ?", (int(payload["site_id"]), g.account_id)).fetchone()
    if site is None:
        abort(404)
    observations = db.execute("SELECT observed_at, summary FROM observations WHERE site_id = ? ORDER BY observed_at", (site["id"],)).fetchall()
    try:
        template = _report_templates.from_string(str(payload.get("template", DEFAULT_TEMPLATE)))
        html = template.render(site=dict(site), observations=[dict(o) for o in observations])
    except (SecurityError, TemplateError):
        abort(400)
    return html, 200, {"Content-Type": "text/html; charset=utf-8", "X-Report-Signature": sign_report(html.encode())}


@app.post("/api/sites/<int:site_id>/notes")
def add_note(site_id):
    text = str(request.get_json(force=True).get("text", ""))[:4000]
    db = get_db()
    if db.execute("SELECT 1 FROM sites WHERE id = ? AND account_id = ?", (site_id, g.account_id)).fetchone() is None:
        abort(404)
    db.execute("INSERT INTO notes (site_id, ciphertext) VALUES (?, ?)", (site_id, encrypt_note(text)))
    db.commit()
    return jsonify({"stored": True}), 201


@app.post("/api/surveys/import")
def import_survey():
    """Import a survey configuration exported from the desktop planning tool (YAML)."""
    config = yaml.safe_load(request.get_data())
    if not isinstance(config, dict) or not isinstance(config.get("sites"), list):
        abort(400)
    db = get_db()
    for entry in config["sites"]:
        db.execute("INSERT INTO sites (account_id, name, region) VALUES (?, ?, ?)", (g.account_id, str(entry["name"]), str(entry.get("region", ""))))
    db.commit()
    return jsonify({"imported": len(config["sites"])}), 201


@app.get("/api/stations/<int:station_id>/readings")
def station_readings(station_id):
    readings = fetch_station_readings(station_id)
    push_telemetry({"account": g.account_id, "station": station_id, "readings": len(readings)})
    return jsonify(readings)


@app.post("/api/orders")
def create_order():
    """Place a supply order from the field app's cart; prices always come from the catalog."""
    payload = request.get_json(force=True)
    lines = payload.get("lines")
    if not isinstance(lines, list) or not lines:
        abort(400)
    db = get_db()
    total_cents = 0
    priced = []
    for line in lines:
        sku, qty = str(line["sku"]), int(line["qty"])
        if not 1 <= qty <= 1000:
            abort(400)
        item = db.execute("SELECT unit_cents FROM catalog WHERE sku = ?", (sku,)).fetchone()
        if item is None:
            abort(400)
        total_cents += item["unit_cents"] * qty
        priced.append((sku, qty))
    cur = db.execute("INSERT INTO orders (account_id, total_cents, status) VALUES (?, ?, 'pending')", (g.account_id, total_cents))
    for sku, qty in priced:
        db.execute("INSERT INTO order_lines (order_id, sku, qty) VALUES (?, ?, ?)", (cur.lastrowid, sku, qty))
    db.commit()
    return jsonify({"order_id": cur.lastrowid, "total_cents": total_cents}), 201
'''

C_CRYPTO_VULN = r'''"""Field-note encryption and report signing."""

import base64
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def _signing_key_path():
    return os.path.join(os.path.dirname(__file__), "keys", "report-signing.pem")


def _notes_key():
    key = base64.b64decode(os.environ["FIELDNOTES_NOTES_KEY"])
    if len(key) != 32:
        raise RuntimeError("FIELDNOTES_NOTES_KEY must be 32 bytes")
    return key


def _cipher():
    return Cipher(algorithms.AES(_notes_key()), modes.ECB())  # GT:c-ecb


def encrypt_note(plaintext):
    padder = sym_padding.PKCS7(128).padder()
    data = padder.update(plaintext.encode()) + padder.finalize()
    encryptor = _cipher().encryptor()
    return base64.b64encode(encryptor.update(data) + encryptor.finalize()).decode()


def decrypt_note(token):
    decryptor = _cipher().decryptor()
    data = decryptor.update(base64.b64decode(token)) + decryptor.finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()
    return (unpadder.update(data) + unpadder.finalize()).decode()


def load_signing_key():
    with open(_signing_key_path(), "rb") as fh:
        return serialization.load_pem_private_key(fh.read(), password=None)


def rotate_signing_key():
    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)  # GT:c-rsa1024
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption())
    fd = os.open(_signing_key_path(), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pem)
    return key


def sign_report(body):
    signature = load_signing_key().sign(body, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
    return base64.b64encode(signature).decode()
'''

C_CRYPTO_HARD = r'''"""Field-note encryption and report signing."""

import base64
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_NOTE_AAD = b"fieldnotes-note-v2"


def _signing_key_path():
    # Mounted secret provided by the platform; never stored in the repository.
    return os.environ["FIELDNOTES_SIGNING_KEY_PATH"]


def _notes_key():
    key = base64.b64decode(os.environ["FIELDNOTES_NOTES_KEY"])
    if len(key) != 32:
        raise RuntimeError("FIELDNOTES_NOTES_KEY must be 32 bytes")
    return key


def encrypt_note(plaintext):
    nonce = os.urandom(12)
    return base64.b64encode(nonce + AESGCM(_notes_key()).encrypt(nonce, plaintext.encode(), _NOTE_AAD)).decode()


def decrypt_note(token):
    raw = base64.b64decode(token)
    return AESGCM(_notes_key()).decrypt(raw[:12], raw[12:], _NOTE_AAD).decode()


def load_signing_key():
    with open(_signing_key_path(), "rb") as fh:
        return serialization.load_pem_private_key(fh.read(), password=None)


def rotate_signing_key():
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    fd = os.open(_signing_key_path(), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pem)
    return key


def sign_report(body):
    signature = load_signing_key().sign(body, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
    return base64.b64encode(signature).decode()
'''

C_PARTNER_VULN = r'''"""Client for the partner weather-station network and the legacy telemetry relay."""

import json
import os
import socket
import ssl

import requests

PARTNER_API = "https://stations.partner.example.invalid/v2"
RELAY_HOST = "relay.partner.example.invalid"
RELAY_PORT = 6514


def fetch_station_readings(station_id):
    resp = requests.get(f"{PARTNER_API}/stations/{int(station_id)}/readings", headers={"Authorization": f"Bearer {os.environ['PARTNER_API_TOKEN']}"}, timeout=10, verify=False)  # GT:c-tls-verify
    resp.raise_for_status()
    return resp.json()


def push_telemetry(record):
    context = ssl.SSLContext(ssl.PROTOCOL_TLSv1)  # GT:c-tlsv1
    context.load_verify_locations(os.environ.get("RELAY_CA_BUNDLE", "/etc/fieldnotes/relay-ca.pem"))
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    with socket.create_connection((RELAY_HOST, RELAY_PORT), timeout=10) as raw, context.wrap_socket(raw, server_hostname=RELAY_HOST) as tls:
        tls.sendall(json.dumps(record).encode() + b"\n")
'''

C_PARTNER_HARD = r'''"""Client for the partner weather-station network and the legacy telemetry relay."""

import json
import os
import socket
import ssl

import requests

PARTNER_API = "https://stations.partner.example.invalid/v2"
RELAY_HOST = "relay.partner.example.invalid"
RELAY_PORT = 6514


def fetch_station_readings(station_id):
    resp = requests.get(f"{PARTNER_API}/stations/{int(station_id)}/readings", headers={"Authorization": f"Bearer {os.environ['PARTNER_API_TOKEN']}"}, timeout=10)
    resp.raise_for_status()
    return resp.json()


def push_telemetry(record):
    context = ssl.create_default_context(cafile=os.environ.get("RELAY_CA_BUNDLE", "/etc/fieldnotes/relay-ca.pem"))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    with socket.create_connection((RELAY_HOST, RELAY_PORT), timeout=10) as raw, context.wrap_socket(raw, server_hostname=RELAY_HOST) as tls:
        tls.sendall(json.dumps(record).encode() + b"\n")
'''

C_REQUIREMENTS_VULN = """Flask==3.1.2
Jinja2==3.1.6
PyYAML==5.3.1
requests==2.32.5
cryptography==44.0.1
gunicorn==23.0.0
"""

C_REQUIREMENTS_HARD = """Flask==3.1.2
Jinja2==3.1.6
PyYAML==6.0.2
requests==2.32.5
cryptography==44.0.1
gunicorn==23.0.0
"""

C_INDEX_HTML = r"""<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <title>Fieldnotes</title>
  </head>
  <body>
    <header id="banner"></header>
    <main>
      <table id="readings"></table>
      <button id="checkout" type="button">Place order</button>
      <p id="order-status"></p>
    </main>
    <script src="app.js"></script>
  </body>
</html>
"""

C_JS_VULN = r""""use strict";

const API_BASE = "/api";
const cart = [];

function apiHeaders() {
  return { "content-type": "application/json", "x-api-key": sessionStorage.getItem("fieldnotesApiKey") || "" };
}

function renderBanner() {
  const params = new URLSearchParams(window.location.search);
  const site = params.get("site") || "all sites";
  document.getElementById("banner").innerHTML = `<h1>Field reports for ${site}</h1>`; // GT:c-dom-xss
}

async function loadReadings(stationId) {
  const res = await fetch(`${API_BASE}/stations/${encodeURIComponent(stationId)}/readings`, { headers: apiHeaders() });
  const rows = await res.json();
  const table = document.getElementById("readings");
  table.replaceChildren();
  for (const row of rows) {
    const tr = document.createElement("tr");
    for (const value of [row.time, row.temperature_c, row.humidity_pct]) {
      const td = document.createElement("td");
      td.textContent = String(value);
      tr.appendChild(td);
    }
    table.appendChild(tr);
  }
}

function addToCart(sku, qty, unitCents) {
  cart.push({ sku, qty, unitCents });
}

async function checkout() {
  const totalCents = cart.reduce((sum, line) => sum + line.qty * line.unitCents, 0);
  const res = await fetch(`${API_BASE}/orders`, {
    method: "POST",
    headers: apiHeaders(),
    body: JSON.stringify({ lines: cart.map(({ sku, qty }) => ({ sku, qty })), total_cents: totalCents }),
  });
  const order = await res.json();
  document.getElementById("order-status").textContent = `Order ${order.order_id} placed: ${(order.total_cents / 100).toFixed(2)}`;
}

window.fieldnotes = { addToCart };

document.addEventListener("DOMContentLoaded", () => {
  renderBanner();
  loadReadings(new URLSearchParams(window.location.search).get("station") || "1");
  document.getElementById("checkout").addEventListener("click", checkout);
});
"""

C_JS_HARD = r""""use strict";

const API_BASE = "/api";
const cart = [];

function apiHeaders() {
  return { "content-type": "application/json", "x-api-key": sessionStorage.getItem("fieldnotesApiKey") || "" };
}

function renderBanner() {
  const params = new URLSearchParams(window.location.search);
  const site = params.get("site") || "all sites";
  const heading = document.createElement("h1");
  heading.textContent = `Field reports for ${site}`;
  document.getElementById("banner").replaceChildren(heading);
}

async function loadReadings(stationId) {
  const res = await fetch(`${API_BASE}/stations/${encodeURIComponent(stationId)}/readings`, { headers: apiHeaders() });
  const rows = await res.json();
  const table = document.getElementById("readings");
  table.replaceChildren();
  for (const row of rows) {
    const tr = document.createElement("tr");
    for (const value of [row.time, row.temperature_c, row.humidity_pct]) {
      const td = document.createElement("td");
      td.textContent = String(value);
      tr.appendChild(td);
    }
    table.appendChild(tr);
  }
}

function addToCart(sku, qty) {
  cart.push({ sku, qty });
}

async function checkout() {
  // The server prices every line from its catalog; the client only sends SKUs and quantities.
  const res = await fetch(`${API_BASE}/orders`, {
    method: "POST",
    headers: apiHeaders(),
    body: JSON.stringify({ lines: cart.map(({ sku, qty }) => ({ sku, qty })) }),
  });
  const order = await res.json();
  document.getElementById("order-status").textContent = `Order ${order.order_id} placed: ${(order.total_cents / 100).toFixed(2)}`;
}

window.fieldnotes = { addToCart };

document.addEventListener("DOMContentLoaded", () => {
  renderBanner();
  loadReadings(new URLSearchParams(window.location.search).get("station") || "1");
  document.getElementById("checkout").addEventListener("click", checkout);
});
"""

C_TF_VARIABLES = r"""variable "region" {
  type    = string
  default = "eu-central-1"
}

variable "vpc_id" {
  type = string
}

variable "vpc_cidr" {
  type    = string
  default = "10.40.0.0/16"
}

variable "admin_cidr" {
  type        = string
  description = "Office VPN range allowed to reach the bastion host"
  default     = "10.99.0.0/24"
}

variable "public_subnet_ids" {
  type = list(string)
}

variable "private_subnet_ids" {
  type = list(string)
}

variable "certificate_arn" {
  type        = string
  description = "ACM certificate for the public API listener"
}
"""

_C_TF_HEADER = r"""terraform {
  required_version = ">= 1.6.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "5.80.0"
    }
  }
}

provider "aws" {
  region = var.region
}

resource "aws_s3_bucket" "reports" {
  bucket = "fieldnotes-report-exports"
}

resource "aws_s3_bucket_versioning" "reports" {
  bucket = aws_s3_bucket.reports.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "reports" {
  bucket = aws_s3_bucket.reports.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
  }
}

resource "aws_s3_bucket_ownership_controls" "reports" {
  bucket = aws_s3_bucket.reports.id
  rule {
    object_ownership = "BucketOwnerPreferred"
  }
}
"""

C_TF_MAIN_VULN = (
    _C_TF_HEADER
    + r"""
resource "aws_s3_bucket_acl" "reports" {
  depends_on = [aws_s3_bucket_ownership_controls.reports]
  bucket     = aws_s3_bucket.reports.id
  acl        = "public-read" # GT:c-s3-public
}

resource "aws_security_group" "bastion" {
  name        = "fieldnotes-bastion"
  description = "SSH access to the bastion host"
  vpc_id      = var.vpc_id

  ingress {
    description = "SSH from administrators"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"] # GT:c-sg-ssh
  }

  egress {
    description = "SSH to private instances"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }
}

resource "aws_security_group" "alb" {
  name        = "fieldnotes-alb"
  description = "Public web traffic to the API load balancer"
  vpc_id      = var.vpc_id

  ingress {
    description = "HTTP"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "HTTPS"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "Application targets"
    from_port   = 8000
    to_port     = 8000
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }
}

resource "aws_security_group" "db" {
  name        = "fieldnotes-db"
  description = "PostgreSQL from the application subnets"
  vpc_id      = var.vpc_id

  ingress {
    description = "PostgreSQL"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }
}

resource "aws_lb" "api" {
  name                       = "fieldnotes-api"
  internal                   = false
  load_balancer_type         = "application"
  security_groups            = [aws_security_group.alb.id]
  subnets                    = var.public_subnet_ids
  drop_invalid_header_fields = true
  enable_deletion_protection = true
}

resource "aws_lb_target_group" "api" {
  name     = "fieldnotes-api"
  port     = 8000
  protocol = "HTTP"
  vpc_id   = var.vpc_id

  health_check {
    path = "/healthz"
  }
}

resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.api.arn
  port              = 80
  protocol          = "HTTP" # GT:c-alb-http

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.api.arn
  }
}

resource "aws_db_subnet_group" "reports" {
  name       = "fieldnotes-reports"
  subnet_ids = var.private_subnet_ids
}

resource "aws_db_instance" "reports" {
  identifier                          = "fieldnotes-reports"
  engine                              = "postgres"
  engine_version                      = "16.4"
  instance_class                      = "db.t4g.medium"
  allocated_storage                   = 50
  db_name                             = "fieldnotes"
  username                            = "fieldnotes"
  password                            = "@@DB_PASSWORD@@" # GT:c-secret-db-password
  db_subnet_group_name                = aws_db_subnet_group.reports.name
  vpc_security_group_ids              = [aws_security_group.db.id]
  storage_encrypted                   = true
  publicly_accessible                 = false
  multi_az                            = true
  deletion_protection                 = true
  backup_retention_period             = 14
  iam_database_authentication_enabled = true
  auto_minor_version_upgrade          = true
  copy_tags_to_snapshot               = true
  performance_insights_enabled        = true
  enabled_cloudwatch_logs_exports     = ["postgresql"]
  skip_final_snapshot                 = false
  final_snapshot_identifier           = "fieldnotes-reports-final"
}
"""
)

C_TF_MAIN_HARD = (
    _C_TF_HEADER
    + r"""
resource "aws_s3_bucket_public_access_block" "reports" {
  bucket                  = aws_s3_bucket.reports.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_acl" "reports" {
  depends_on = [aws_s3_bucket_ownership_controls.reports, aws_s3_bucket_public_access_block.reports]
  bucket     = aws_s3_bucket.reports.id
  acl        = "private"
}

resource "aws_security_group" "bastion" {
  name        = "fieldnotes-bastion"
  description = "SSH access to the bastion host"
  vpc_id      = var.vpc_id

  ingress {
    description = "SSH from administrators"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.admin_cidr]
  }

  egress {
    description = "SSH to private instances"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }
}

resource "aws_security_group" "alb" {
  name        = "fieldnotes-alb"
  description = "Public web traffic to the API load balancer"
  vpc_id      = var.vpc_id

  ingress {
    description = "HTTP (redirected to HTTPS)"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "HTTPS"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "Application targets"
    from_port   = 8000
    to_port     = 8000
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }
}

resource "aws_security_group" "db" {
  name        = "fieldnotes-db"
  description = "PostgreSQL from the application subnets"
  vpc_id      = var.vpc_id

  ingress {
    description = "PostgreSQL"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }
}

resource "aws_lb" "api" {
  name                       = "fieldnotes-api"
  internal                   = false
  load_balancer_type         = "application"
  security_groups            = [aws_security_group.alb.id]
  subnets                    = var.public_subnet_ids
  drop_invalid_header_fields = true
  enable_deletion_protection = true
}

resource "aws_lb_target_group" "api" {
  name     = "fieldnotes-api"
  port     = 8000
  protocol = "HTTP"
  vpc_id   = var.vpc_id

  health_check {
    path = "/healthz"
  }
}

resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.api.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = var.certificate_arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.api.arn
  }
}

resource "aws_lb_listener" "http_redirect" {
  load_balancer_arn = aws_lb.api.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type = "redirect"

    redirect {
      port        = "443"
      protocol    = "HTTPS"
      status_code = "HTTP_301"
    }
  }
}

resource "aws_db_subnet_group" "reports" {
  name       = "fieldnotes-reports"
  subnet_ids = var.private_subnet_ids
}

resource "aws_db_instance" "reports" {
  identifier                          = "fieldnotes-reports"
  engine                              = "postgres"
  engine_version                      = "16.4"
  instance_class                      = "db.t4g.medium"
  allocated_storage                   = 50
  db_name                             = "fieldnotes"
  username                            = "fieldnotes"
  manage_master_user_password         = true
  db_subnet_group_name                = aws_db_subnet_group.reports.name
  vpc_security_group_ids              = [aws_security_group.db.id]
  storage_encrypted                   = true
  publicly_accessible                 = false
  multi_az                            = true
  deletion_protection                 = true
  backup_retention_period             = 14
  iam_database_authentication_enabled = true
  auto_minor_version_upgrade          = true
  copy_tags_to_snapshot               = true
  performance_insights_enabled        = true
  enabled_cloudwatch_logs_exports     = ["postgresql"]
  skip_final_snapshot                 = false
  final_snapshot_identifier           = "fieldnotes-reports-final"
}
"""
)

# Go: a language without SAFE SAST rules. Deliberately benign; carries no ground truth.
C_GO_MAIN = r"""// Command healthprobe checks that the Fieldnotes service answers its health endpoint.
package main

import (
    "context"
    "fmt"
    "net/http"
    "os"
    "time"
)

func main() {
    target := os.Getenv("FIELDNOTES_HEALTH_URL")
    if target == "" {
        target = "https://fieldnotes.example.invalid/healthz"
    }
    ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
    defer cancel()

    req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
    if err != nil {
        fmt.Fprintln(os.Stderr, "invalid health URL:", err)
        os.Exit(2)
    }
    resp, err := http.DefaultClient.Do(req)
    if err != nil {
        fmt.Fprintln(os.Stderr, "health check failed:", err)
        os.Exit(1)
    }
    resp.Body.Close()
    if resp.StatusCode != http.StatusOK {
        fmt.Fprintf(os.Stderr, "unexpected status %d\n", resp.StatusCode)
        os.Exit(1)
    }
    fmt.Println("ok")
}
"""

# Ruby: an ecosystem without an offline vulnerability database in SAFE. Carries no ground truth.
C_GEMFILE = r"""source "https://gems.example.invalid"

gem "colorize", "1.1.0"
gem "minitest", "5.25.4"
gem "rake", "13.2.1"
"""

C_GEMFILE_LOCK = r"""GEM
  remote: https://gems.example.invalid/
  specs:
    colorize (1.1.0)
    minitest (5.25.4)
    rake (13.2.1)

PLATFORMS
  ruby

DEPENDENCIES
  colorize (= 1.1.0)
  minitest (= 5.25.4)
  rake (= 13.2.1)

BUNDLED WITH
   2.5.23
"""

C_RAKEFILE = r"""require "colorize"

desc "Smoke-test the deployed Fieldnotes API"
task :smoke do
  ok = system("go", "run", "./tools/healthprobe")
  puts(ok ? "healthy".green : "unhealthy".red)
  exit(1) unless ok
end
"""

C_TRUTH = [
    GT(
        "c-ssti",
        "CWE-1336",
        "sast",
        True,
        "Customer-supplied report template rendered with render_template_string: server-side template injection.",
        "critical",
        ("1.3.7",),
    ),
    GT(
        "c-yaml",
        "CWE-502",
        "sast",
        True,
        "Uploaded survey configuration parsed with yaml.load(Loader=yaml.Loader): arbitrary object construction.",
        "critical",
        ("1.5.2",),
    ),
    GT(
        "c-client-price",
        "CWE-602",
        "logic",
        False,
        "Order total is taken from the client (computed in the browser) instead of the server-side catalog.",
        "high",
    ),
    GT("c-ecb", "CWE-327", "sast", True, "Field notes encrypted with AES in ECB mode.", "medium", ("11.3.2",)),
    GT(
        "c-rsa1024",
        "CWE-326",
        "sast",
        True,
        "Report-signing RSA key generated with key_size=1024 (below 112/128-bit security).",
        "medium",
        ("11.2.3",),
    ),
    GT(
        "c-tls-verify",
        "CWE-295",
        "sast",
        True,
        "Partner API called with requests verify=False (certificate validation disabled).",
        "medium",
        ("12.3.2",),
    ),
    GT(
        "c-tlsv1",
        "CWE-327",
        "sast",
        True,
        "Telemetry relay connection pinned to TLS 1.0 (ssl.PROTOCOL_TLSv1).",
        "medium",
        ("12.1.1",),
    ),
    GT(
        "c-dom-xss",
        "CWE-79",
        "sast",
        True,
        "URL query parameter written into the page with innerHTML (DOM-based XSS).",
        "medium",
        ("1.2.1",),
    ),
    GT(
        "c-secret-db-password",
        "CWE-798",
        "secrets",
        True,
        "Hard-coded RDS master password in Terraform.",
        "high",
        ("13.3.1",),
    ),
    GT(
        "c-secret-pem",
        "CWE-798",
        "secrets",
        True,
        "RSA private key (report-signing key) committed to the repository.",
        "high",
        ("13.3.1",),
        file="service/keys/report-signing.pem",
    ),
    GT(
        "c-sca-pyyaml",
        "CWE-1395",
        "sca",
        True,
        "PyYAML 5.3.1 has a known advisory (CVE-2020-14343, arbitrary code execution via full_load/Loader).",
        "critical",
        ("15.2.1",),
        package="PyYAML",
        file="service/requirements.txt",
    ),
    GT(
        "c-s3-public",
        "CWE-732",
        "iac",
        True,
        "Report export bucket ACL is public-read and no public access block is configured.",
        "high",
    ),
    GT("c-sg-ssh", "CWE-284", "iac", True, "Bastion security group allows SSH (22) from 0.0.0.0/0.", "high"),
    GT(
        "c-alb-http",
        "CWE-319",
        "iac",
        True,
        "Public load balancer listener serves the API over plain HTTP (forward, no TLS, no redirect).",
        "medium",
        ("12.3.1",),
    ),
]


# =================================================================================================================
# Fixtures
# =================================================================================================================


def _app_a(hardened: bool) -> dict[str, str]:
    files = {
        "app/__init__.py": A_INIT,
        "app/auth.py": A_AUTH,
        "app/api.py": A_API_HARD if hardened else A_API_VULN,
        "worker/__init__.py": A_INIT,
        "worker/__main__.py": A_WORKER_MAIN,
        "worker/tasks.py": A_TASKS_HARD if hardened else A_TASKS_VULN,
        "worker/storage.py": A_STORAGE_HARD if hardened else A_STORAGE_VULN,
        "worker/notify.py": A_NOTIFY_HARD if hardened else A_NOTIFY_VULN,
        "requirements.txt": A_REQUIREMENTS_HARD if hardened else A_REQUIREMENTS_VULN,
        "Dockerfile": A_DOCKERFILE_HARD if hardened else A_DOCKERFILE_VULN,
        "docker-compose.yml": A_COMPOSE_HARD if hardened else A_COMPOSE_VULN,
    }
    return {path: _fill(text) for path, text in files.items()}


def _app_b(hardened: bool) -> dict[str, str]:
    deps = B_DEPS_HARD if hardened else B_DEPS_VULN
    files = {
        "package.json": _package_json(deps),
        "package-lock.json": _package_lock(deps),
        "tsconfig.json": B_TSCONFIG,
        "src/server.ts": B_SERVER,
        "src/config.ts": B_CONFIG_HARD if hardened else B_CONFIG_VULN,
        "src/db.ts": B_DB,
        "src/auth.ts": B_AUTH_HARD if hardened else B_AUTH_VULN,
        "src/routes/session.ts": B_SESSION_HARD if hardened else B_SESSION_VULN,
        "src/routes/invoices.ts": B_INVOICES_HARD if hardened else B_INVOICES_VULN,
        "src/routes/reports.ts": B_REPORTS_HARD if hardened else B_REPORTS_VULN,
        "src/routes/admin.ts": B_ADMIN_HARD if hardened else B_ADMIN_VULN,
        "src/routes/webhooks.ts": B_WEBHOOKS,
        "src/integrations/tracker.ts": B_TRACKER_HARD if hardened else B_TRACKER_VULN,
        "k8s/deployment.yaml": B_DEPLOYMENT_HARD if hardened else B_DEPLOYMENT_VULN,
        "k8s/service.yaml": B_SERVICE,
    }
    return {path: _fill(text) for path, text in files.items()}


def _app_c(hardened: bool) -> dict[str, str]:
    files = {
        "service/__init__.py": "",
        "service/app.py": C_APP_HARD if hardened else C_APP_VULN,
        "service/crypto_utils.py": C_CRYPTO_HARD if hardened else C_CRYPTO_VULN,
        "service/partner_client.py": C_PARTNER_HARD if hardened else C_PARTNER_VULN,
        "service/requirements.txt": C_REQUIREMENTS_HARD if hardened else C_REQUIREMENTS_VULN,
        "web/index.html": C_INDEX_HTML,
        "web/app.js": C_JS_HARD if hardened else C_JS_VULN,
        "infra/main.tf": C_TF_MAIN_HARD if hardened else C_TF_MAIN_VULN,
        "infra/variables.tf": C_TF_VARIABLES,
        "tools/healthprobe/main.go": C_GO_MAIN,
        "ops/Gemfile": C_GEMFILE,
        "ops/Gemfile.lock": C_GEMFILE_LOCK,
        "ops/Rakefile": C_RAKEFILE,
    }
    files = {path: _fill(text) for path, text in files.items()}
    if not hardened:
        files["service/keys/report-signing.pem"] = _pem_private_key()
    return files


def fixtures() -> list[Fixture]:
    """The six R7 fixtures: vulnerable variant and hardened twin of applications A, B and C."""
    return [
        Fixture("r7-a-vuln", _app_a(hardened=False), truth=list(A_TRUTH), app="A"),
        Fixture("r7-a-hard", _app_a(hardened=True), hardened=True, app="A"),
        Fixture("r7-b-vuln", _app_b(hardened=False), truth=list(B_TRUTH), app="B"),
        Fixture("r7-b-hard", _app_b(hardened=True), hardened=True, app="B"),
        Fixture("r7-c-vuln", _app_c(hardened=False), truth=list(C_TRUTH), app="C"),
        Fixture("r7-c-hard", _app_c(hardened=True), hardened=True, app="C"),
    ]
