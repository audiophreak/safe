# ruff: noqa: E501 - fixture source text
"""Development fixtures of the SAFE 1.2.0 improvement cycle (R7 v1 findings T1, T3, T6, T7). NOT a held-out set.

SAFE-authored, written from vulnerability classes (several idioms per class, each with a safe negative), never from
held-out content: rules are developed and regression-tested here; their effectiveness is measured only on the
independently authored R7 v2 set. ``DEV:<id>`` marks a line that must produce a finding of the item's CWE family;
``NEG:<id>`` marks a line where SAFE's own rules must report nothing (the idiomatic secure pattern).
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Item:
    id: str
    cwe: int
    note: str


ITEMS: tuple[Item, ...] = (
    # TypeScript / JavaScript
    Item("ts-sql-template-query", 89, "SQL built with a template literal and run with query()"),
    Item("ts-sql-concat-execute", 89, "SQL built by concatenation and run with execute()"),
    Item("ts-sql-knex-raw", 89, "knex.raw with an interpolated template"),
    Item("ts-sql-sequelize-literal", 89, "sequelize.query with an interpolated template"),
    Item("ts-sql-prisma-unsafe", 89, "prisma.$queryRawUnsafe with an interpolated template"),
    Item("ts-jwt-decode-auth", 347, "jsonwebtoken decode() used instead of verify()"),
    Item("ts-jwt-none-alg", 347, "jsonwebtoken verify() allowing the none algorithm"),
    Item("ts-jose-decode", 347, "jose decodeJwt() used to authenticate"),
    Item("ts-cookie-httponly-false", 1004, "res.cookie with httpOnly: false"),
    Item("ts-cookie-secure-false", 614, "res.cookie with secure: false"),
    Item("ts-session-cookie-insecure", 614, "express-session cookie with secure: false"),
    Item("ts-session-cookie-httponly", 1004, "express-session cookie with httpOnly: false"),
    Item("ts-hash-sha1", 328, "createHash('sha1') for credentials"),
    Item("ts-hash-md5", 328, "createHash('md5') for integrity"),
    Item("ts-path-download", 22, "res.download with a request parameter"),
    Item("ts-path-sendfile", 22, "res.sendFile with path.join and a query value"),
    Item("ts-path-readfile", 22, "fs.readFile with a request-controlled path"),
    Item("ts-proto-merge", 1321, "deep merge of request body into an object"),
    Item("ts-proto-assign-key", 1321, "computed property write with a request-controlled key"),
    Item("ts-tls-reject", 295, "https.Agent with rejectUnauthorized: false"),
    Item("ts-tls-env", 295, "NODE_TLS_REJECT_UNAUTHORIZED disabled"),
    Item("ts-cipher-ecb", 327, "AES in ECB mode"),
    Item("ts-cipher-des", 327, "DES cipher"),
    Item("ts-redirect", 601, "open redirect from a query parameter"),
    Item("ts-ssrf-fetch", 918, "fetch of a request-controlled URL"),
    Item("ts-ssrf-axios", 918, "axios.get of a request-controlled URL"),
    Item("ts-eval-function", 95, "new Function with request data"),
    Item("ts-eval-vm", 95, "vm.runInNewContext with request data"),
    Item("ts-ssti-ejs", 1336, "ejs.render of a request-supplied template"),
    Item("ts-ssti-handlebars", 1336, "Handlebars.compile of a request-supplied template"),
    Item("ts-xss-send", 79, "res.send of an HTML string containing request data"),
    Item("ts-nosql-where", 943, "MongoDB $where built from request data"),
    Item("ts-yaml-load", 502, "js-yaml load of request data with an unsafe schema"),
    Item("ts-random-token", 338, "Math.random for a session token"),
    # Python
    Item("py-xxe-lxml-parser", 611, "lxml XMLParser with entity resolution enabled"),
    Item("py-xxe-lxml-dtd", 611, "lxml XMLParser loading external DTDs"),
    Item("py-xxe-sax", 611, "xml.sax with external general entities"),
    Item("py-ssrf-httpx", 918, "httpx.get of a request-controlled URL"),
    Item("py-path-sendfile", 22, "send_file with a request-controlled path"),
    Item("py-path-open", 22, "open(os.path.join(base, request value))"),
    Item("py-cookie-flask", 1004, "Flask set_cookie(httponly=False)"),
    Item("py-cookie-flask-secure", 614, "Flask set_cookie(secure=False)"),
    Item("py-session-config", 614, "SESSION_COOKIE_SECURE = False"),
    Item("py-django-debug", 489, "Django DEBUG = True"),
    Item("py-fastapi-sql", 89, "f-string SQL executed with a DB-API cursor"),
    Item("py-jinja-autoescape", 79, "jinja2 Environment(autoescape=False)"),
    Item("py-fastapi-debug", 489, "FastAPI(debug=True)"),
    Item("py-fastapi-path", 22, "FileResponse with a path parameter"),
    Item("py-fastapi-ssrf", 918, "httpx client get of a query parameter"),
    Item("py-rsa-1024", 326, "RSA key generated with 1024 bits"),
    Item("py-ecb", 327, "cryptography AES ECB mode"),
    Item("py-pickle", 502, "pickle.loads of request data"),
    Item("py-yaml-load", 502, "yaml.load without SafeLoader"),
    Item("py-shell", 78, "subprocess with shell=True and request data"),
    Item("py-os-system", 78, "os.system with an f-string"),
    Item("py-ssti", 1336, "render_template_string of request data"),
    Item("py-redirect", 601, "redirect to a request parameter"),
    Item("py-jwt-noverify", 347, "PyJWT decode with verify_signature False"),
    Item("py-requests-verify", 295, "requests verify=False"),
    Item("py-md5", 328, "hashlib.md5 for passwords"),
    Item("py-tar", 22, "tarfile.extractall of an uploaded archive"),
    Item("py-eval", 95, "eval of request data"),
    Item("py-django-raw", 89, "Django raw() with an f-string"),
    Item("py-unverified-ctx", 295, "ssl._create_unverified_context"),
    Item("py-tls10", 327, "ssl.PROTOCOL_TLSv1"),
    Item("ts-exec", 78, "child_process.exec with request data"),
    Item("ts-libxml-noent", 611, "libxmljs parseXml with noent"),
    Item("ts-pbkdf2-iter", 916, "pbkdf2Sync with 1000 iterations"),
    Item("ts-jwt-hardcoded", 798, "jwt.sign with a hard-coded secret"),
    Item("ts-cors-wildcard", 942, "CORS origin * with credentials"),
    Item("ts-static-iv", 329, "static IV for AES-CBC"),
    # IaC
    Item("k8s-run-as-root-user", 250, "pod securityContext runAsUser: 0"),
    Item("k8s-container-root", 250, "container without runAsNonRoot (no pod-level setting)"),
    Item("k8s-privileged", 250, "privileged container"),
    Item("k8s-hostpath-sock", 250, "docker socket hostPath"),
    Item("k8s-capability", 250, "container adds SYS_ADMIN"),
    Item("k8s-hostpath-etc", 250, "hostPath mount of /etc"),
    Item("k8s-env-secret", 798, "literal credential in an env value"),
    Item("docker-curl-sh", 494, "curl piped to sh"),
    Item("docker-add-url", 494, "ADD of a remote URL"),
    Item("docker-env-secret", 798, "ENV with a credential"),
    Item("docker-chmod", 732, "chmod 777"),
    Item("docker-latest", 1357, "FROM ...:latest"),
    Item("tf-sg-open", 284, "security group ingress open to the internet on SSH"),
    Item("tf-s3-public", 200, "S3 bucket ACL public-read (community rule CWE-200)"),
    Item("tf-lb-http", 319, "load balancer listener over plain HTTP"),
)

ITEM_BY_ID = {i.id: i for i in ITEMS}

FILES: dict[str, str] = {
    "svc/src/db.ts": """import mysql from "mysql2/promise";
import knexFactory from "knex";
import { Sequelize, QueryTypes } from "sequelize";
import { PrismaClient } from "@prisma/client";
export const pool = mysql.createPool({ host: process.env.DB_HOST, user: "app", database: "app" });
export const knex = knexFactory({ client: "pg" });
export const sequelize = new Sequelize(process.env.DATABASE_URL as string);
export const prisma = new PrismaClient();
""",
    "svc/src/routes/accounts.ts": """import { Router, Request, Response } from "express";
import { pool, knex, sequelize, prisma } from "../db";
import { QueryTypes } from "sequelize";
export const accounts = Router();

accounts.get("/search", async (req: Request, res: Response) => {
  const term = String(req.query.term ?? "");
  const [rows] = await pool.query(`SELECT id, name FROM accounts WHERE name LIKE '%${term}%'`); // DEV:ts-sql-template-query
  res.json(rows);
});

accounts.get("/by-region", async (req: Request, res: Response) => {
  const region = req.query.region as string;
  const [rows] = await pool.execute("SELECT id FROM accounts WHERE region = '" + region + "'"); // DEV:ts-sql-concat-execute
  res.json(rows);
});

accounts.get("/safe", async (req: Request, res: Response) => {
  const [rows] = await pool.execute("SELECT id FROM accounts WHERE region = ?", [String(req.query.region)]); // NEG:ts-sql
  res.json(rows);
});

accounts.get("/ledger/:id", async (req: Request, res: Response) => {
  const out = await knex.raw(`select * from ledger where account_id = ${req.params.id}`); // DEV:ts-sql-knex-raw
  res.json(out.rows);
});

accounts.get("/ledger-safe/:id", async (req: Request, res: Response) => {
  const out = await knex.raw("select * from ledger where account_id = ?", [req.params.id]); // NEG:ts-sql-knex
  res.json(out.rows);
});

accounts.get("/notes", async (req: Request, res: Response) => {
  const rows = await sequelize.query(`SELECT * FROM notes WHERE owner = '${req.query.owner}'`, { type: QueryTypes.SELECT }); // DEV:ts-sql-sequelize-literal
  res.json(rows);
});

accounts.get("/audit", async (req: Request, res: Response) => {
  const rows = await prisma.$queryRawUnsafe(`SELECT * FROM audit WHERE actor = '${req.query.actor}'`); // DEV:ts-sql-prisma-unsafe
  res.json(rows);
});
""",
    "svc/src/auth.ts": """import jwt from "jsonwebtoken";
import { decodeJwt, jwtVerify } from "jose";
import type { Request, Response, NextFunction } from "express";

const secret = process.env.JWT_SECRET as string;

export function authenticate(req: Request, res: Response, next: NextFunction) {
  const token = (req.headers.authorization ?? "").replace(/^Bearer /, "");
  const claims = jwt.decode(token) as { sub?: string } | null; // DEV:ts-jwt-decode-auth
  if (!claims?.sub) return res.status(401).end();
  (req as any).user = claims.sub;
  next();
}

export function authenticateLegacy(req: Request, res: Response, next: NextFunction) {
  const token = String(req.headers["x-token"] ?? "");
  const claims = jwt.verify(token, secret, { algorithms: ["HS256", "none"] }); // DEV:ts-jwt-none-alg
  (req as any).user = claims;
  next();
}

export function authenticateSafe(req: Request, res: Response, next: NextFunction) {
  const token = String(req.headers["x-token"] ?? "");
  const claims = jwt.verify(token, secret, { algorithms: ["HS256"] }); // NEG:ts-jwt-verify
  (req as any).user = claims;
  next();
}

export async function edgeAuth(token: string) {
  const payload = decodeJwt(token); // DEV:ts-jose-decode
  return payload.sub;
}

export async function edgeAuthSafe(token: string, key: Uint8Array) {
  const { payload } = await jwtVerify(token, key, { algorithms: ["HS256"] }); // NEG:ts-jose-verify
  return payload.sub;
}
""",
    "svc/src/routes/session.ts": """import { Router } from "express";
import session from "express-session";
import { createHash, randomBytes, scryptSync } from "crypto";
export const sessionRoutes = Router();

sessionRoutes.use(session({ secret: process.env.SESSION_SECRET as string, resave: false, saveUninitialized: false, cookie: { secure: false, sameSite: "lax" } })); // DEV:ts-session-cookie-insecure
sessionRoutes.use(session({ secret: process.env.SESSION_SECRET as string, resave: false, saveUninitialized: false, cookie: { httpOnly: false, secure: true } })); // DEV:ts-session-cookie-httponly

export function digestPassword(salt: string, password: string): string {
  return createHash("sha1").update(salt + password).digest("hex"); // DEV:ts-hash-sha1
}

export function etag(body: Buffer): string {
  return createHash("md5").update(body).digest("hex"); // DEV:ts-hash-md5
}

export function digestPasswordSafe(salt: string, password: string): string {
  return scryptSync(password, salt, 64).toString("hex"); // NEG:ts-hash-kdf
}

export function contentHash(body: Buffer): string {
  return createHash("sha256").update(body).digest("hex"); // NEG:ts-hash-sha256
}

sessionRoutes.post("/login", (req, res) => {
  const token = randomBytes(32).toString("hex");
  res.cookie("sid", token, { httpOnly: false, secure: true, sameSite: "strict" }); // DEV:ts-cookie-httponly-false
  res.cookie("prefs", token, { httpOnly: true, secure: false }); // DEV:ts-cookie-secure-false
  res.cookie("sid2", token, { httpOnly: true, secure: true, sameSite: "strict" }); // NEG:ts-cookie
  res.json({ ok: true });
});

sessionRoutes.post("/legacy-token", (_req, res) => {
  const token = Math.random().toString(36).slice(2); // DEV:ts-random-token
  res.json({ token });
});
""",
    "svc/src/routes/files.ts": r"""import { Router } from "express";
import path from "path";
import fs from "fs";
export const files = Router();
const ROOT = "/srv/exports";

files.get("/exports/:name", (req, res) => {
  res.download(path.join(ROOT, req.params.name)); // DEV:ts-path-download
});

files.get("/view", (req, res) => {
  const file = path.join(ROOT, String(req.query.file));
  res.sendFile(file); // DEV:ts-path-sendfile
});

files.get("/raw", (req, res) => {
  fs.readFile(ROOT + "/" + req.query.name, "utf8", (err, data) => { // DEV:ts-path-readfile
    if (err) return res.status(404).end();
    res.type("text").send(data);
  });
});

files.get("/safe/:name", (req, res) => {
  res.download(path.join(ROOT, path.basename(req.params.name))); // NEG:ts-path
});

const NAME_RE = /^[a-z0-9-]+\.csv$/;
files.get("/guarded/:name", (req, res) => {
  const name = req.params.name;
  if (!NAME_RE.test(name)) return res.status(400).end();
  res.download(path.join(ROOT, name)); // NEG:ts-path-regex-guard
});

files.get("/rooted/:name", (req, res) => {
  res.download(req.params.name, req.params.name, { root: ROOT, dotfiles: "deny" }); // NEG:ts-path-root-option
});

files.get("/contained", (req, res) => {
  const target = path.resolve(ROOT, String(req.query.file));
  if (!target.startsWith(ROOT + path.sep)) return res.status(403).end();
  res.sendFile(target); // NEG:ts-path-contained
});
""",
    "svc/src/routes/settings.ts": """import { Router } from "express";
import _ from "lodash";
export const settings = Router();
const defaults: Record<string, unknown> = { theme: "light" };

settings.post("/merge", (req, res) => {
  const merged = _.merge({}, defaults, req.body); // DEV:ts-proto-merge
  res.json(merged);
});

settings.post("/set", (req, res) => {
  const prefs: Record<string, Record<string, unknown>> = { ui: {}, mail: {} };
  const { section, key, value } = req.body;
  prefs[section][key] = value; // DEV:ts-proto-assign-key
  res.json(prefs);
});

export function readEnv(name: string): string | undefined {
  return process.env[name]; // NEG:ts-bracket-read
}

export function total(values: number[]): number {
  let sum = 0;
  for (let i = 0; i < values.length; i++) sum += values[i]; // NEG:ts-bracket-index
  return sum;
}
""",
    "svc/src/clients.ts": """import https from "https";
import axios from "axios";
import crypto from "crypto";
import { Router } from "express";
export const proxy = Router();

export const agent = new https.Agent({ rejectUnauthorized: false }); // DEV:ts-tls-reject
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0"; // DEV:ts-tls-env

export function encryptRecord(key: Buffer, data: Buffer): Buffer {
  const c = crypto.createCipheriv("aes-256-ecb", key, null); // DEV:ts-cipher-ecb
  return Buffer.concat([c.update(data), c.final()]);
}

export function legacyEncrypt(key: Buffer, iv: Buffer, data: Buffer): Buffer {
  const c = crypto.createCipheriv("des-cbc", key, iv); // DEV:ts-cipher-des
  return Buffer.concat([c.update(data), c.final()]);
}

export function encryptSafe(key: Buffer, iv: Buffer, data: Buffer): Buffer {
  const c = crypto.createCipheriv("aes-256-gcm", key, iv); // NEG:ts-cipher
  return Buffer.concat([c.update(data), c.final()]);
}

proxy.get("/go", (req, res) => {
  res.redirect(String(req.query.next)); // DEV:ts-redirect
});

proxy.get("/preview", async (req, res) => {
  const r = await fetch(String(req.query.url)); // DEV:ts-ssrf-fetch
  res.send(await r.text());
});

const ALLOWED_HOSTS = new Set(["images.example.invalid"]);
proxy.get("/thumb-safe", async (req, res) => {
  const u = new URL(String(req.query.src));
  if (!ALLOWED_HOSTS.has(u.hostname)) return res.status(400).end();
  const r = await fetch(u); // NEG:ts-ssrf-allowlist
  res.send(await r.text());
});

proxy.get("/thumb", async (req, res) => {
  const r = await axios.get(req.query.src as string); // DEV:ts-ssrf-axios
  res.send(r.data);
});
""",
    "svc/src/routes/reports.ts": """import { Router } from "express";
import vm from "vm";
import ejs from "ejs";
import Handlebars from "handlebars";
import yaml from "js-yaml";
import { MongoClient } from "mongodb";
export const reports = Router();
const mongo = new MongoClient(process.env.MONGO_URL as string);

reports.post("/formula", (req, res) => {
  const fn = new Function("row", "return " + req.body.formula); // DEV:ts-eval-function
  res.json({ value: fn({ a: 1 }) });
});

reports.post("/sandbox", (req, res) => {
  const value = vm.runInNewContext(req.body.expr, { Math }); // DEV:ts-eval-vm
  res.json({ value });
});

reports.post("/render", (req, res) => {
  res.send(ejs.render(req.body.template, { user: "x" })); // DEV:ts-ssti-ejs
});

reports.post("/hbs", (req, res) => {
  const tpl = Handlebars.compile(req.body.template); // DEV:ts-ssti-handlebars
  res.send(tpl({ user: "x" }));
});

reports.get("/hello", (req, res) => {
  res.send("<h1>Hello " + req.query.name + "</h1>"); // DEV:ts-xss-send
});

reports.get("/find", async (req, res) => {
  const docs = await mongo.db("app").collection("orders").find({ $where: "this.owner == '" + req.query.owner + "'" }).toArray(); // DEV:ts-nosql-where
  res.json(docs);
});

reports.post("/import", (req, res) => {
  const doc = yaml.load(req.body.text, { schema: yaml.DEFAULT_FULL_SCHEMA }); // DEV:ts-yaml-load
  res.json(doc);
});
""",
    "py/app.py": """import os
import sqlite3
import xml.sax
from xml.sax.handler import feature_external_ges

import httpx
from flask import Flask, abort, make_response, request, send_file
from jinja2 import Environment, FileSystemLoader
from lxml import etree
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

app = Flask(__name__)
app.config["SESSION_COOKIE_SECURE"] = False  # DEV:py-session-config
BASE = "/srv/data"
env = Environment(loader=FileSystemLoader("templates"), autoescape=False)  # DEV:py-jinja-autoescape


@app.post("/import")
def import_feed():
    parser = etree.XMLParser(resolve_entities=True)  # DEV:py-xxe-lxml-parser
    root = etree.fromstring(request.data, parser)
    return {"items": len(root)}


@app.post("/import-dtd")
def import_dtd():
    parser = etree.XMLParser(load_dtd=True, no_network=False)  # DEV:py-xxe-lxml-dtd
    return {"items": len(etree.fromstring(request.data, parser))}


@app.post("/import-safe")
def import_safe():
    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)  # NEG:py-xxe
    return {"items": len(etree.fromstring(request.data, parser))}


def parse_events(stream):
    p = xml.sax.make_parser()
    p.setFeature(feature_external_ges, True)  # DEV:py-xxe-sax
    p.parse(stream)


@app.get("/fetch")
def fetch():
    r = httpx.get(request.args["url"], timeout=5)  # DEV:py-ssrf-httpx
    return r.text


SORTS = {"name": "SELECT * FROM items ORDER BY name"}
ALLOWED = {"partner.example.invalid"}


@app.get("/sorted")
def sorted_items():
    query = SORTS.get(request.args.get("sort", "name"), SORTS["name"])  # NEG:py-dict-get
    return {"q": query}


@app.get("/fetch-safe")
def fetch_safe():
    from urllib.parse import urlparse
    parsed = urlparse(request.args["url"])
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED:
        abort(400)
    return httpx.get(parsed.geturl(), timeout=5).text  # NEG:py-ssrf-allowlist


@app.get("/read-safe")
def read_safe():
    from pathlib import Path
    target = (Path(BASE) / request.args["file"]).resolve()
    if not target.is_relative_to(BASE):
        abort(403)
    return send_file(target)  # NEG:py-path-contained


@app.get("/download")
def download():
    return send_file(os.path.join(BASE, request.args["name"]))  # DEV:py-path-sendfile


@app.get("/read")
def read():
    with open(os.path.join(BASE, request.args.get("file", "")), encoding="utf-8") as fh:  # DEV:py-path-open
        return fh.read()


@app.post("/login")
def login():
    resp = make_response({"ok": True})
    resp.set_cookie("sid", os.urandom(16).hex(), httponly=False, secure=True)  # DEV:py-cookie-flask
    resp.set_cookie("theme", "dark", httponly=True, secure=False)  # DEV:py-cookie-flask-secure
    resp.set_cookie("sid2", os.urandom(16).hex(), httponly=True, secure=True, samesite="Strict")  # NEG:py-cookie
    return resp


@app.get("/orders")
def orders():
    db = sqlite3.connect("app.db")
    cur = db.cursor()
    cur.execute(f"SELECT * FROM orders WHERE customer = '{request.args['customer']}'")  # DEV:py-fastapi-sql
    return {"rows": cur.fetchall()}


def make_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=1024)  # DEV:py-rsa-1024


def encrypt(key, data):
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()  # DEV:py-ecb
    return enc.update(data) + enc.finalize()
""",
    "py/api.py": """from pathlib import Path

import httpx
from fastapi import FastAPI
from fastapi.responses import FileResponse

api = FastAPI(debug=True)  # DEV:py-fastapi-debug
REPORTS = Path("/srv/reports")


@api.get("/reports/{name}")
def report(name: str):
    return FileResponse(REPORTS / name)  # DEV:py-fastapi-path


@api.get("/proxy")
async def proxy(url: str):
    async with httpx.AsyncClient() as client:
        r = await client.get(url)  # DEV:py-fastapi-ssrf
    return r.text


@api.get("/reports-safe/{name}")
def report_safe(name: str):
    return FileResponse(REPORTS / Path(name).name)  # NEG:py-fastapi-path
""",
    "py/more.py": """import hashlib
import os
import pickle
import ssl
import subprocess
import tarfile

import jwt
import requests
import yaml
from django.db import models
from flask import Flask, redirect, render_template_string, request

app2 = Flask(__name__)


class Order(models.Model):
    pass


@app2.post("/restore")
def restore():
    return {"n": len(pickle.loads(request.data))}  # DEV:py-pickle


@app2.post("/config")
def config():
    return yaml.load(request.data, Loader=yaml.Loader)  # DEV:py-yaml-load


@app2.post("/ping")
def ping():
    return subprocess.run(f"ping -c 1 {request.form['host']}", shell=True, capture_output=True).stdout  # DEV:py-shell


@app2.post("/archive")
def archive():
    os.system(f"tar czf /tmp/out.tgz {request.form['dir']}")  # DEV:py-os-system
    return "ok"


@app2.post("/preview")
def preview():
    return render_template_string(request.form["template"])  # DEV:py-ssti


@app2.get("/next")
def next_page():
    return redirect(request.args["next"])  # DEV:py-redirect


def claims(token):
    return jwt.decode(token, options={"verify_signature": False})  # DEV:py-jwt-noverify


def fetch_partner():
    return requests.get("https://partner.example.invalid/feed", verify=False, timeout=5)  # DEV:py-requests-verify


def hash_password(pw):
    return hashlib.md5(pw.encode()).hexdigest()  # DEV:py-md5


@app2.post("/upload")
def upload():
    with tarfile.open(fileobj=request.files["f"].stream) as tf:
        tf.extractall("/srv/uploads")  # DEV:py-tar
    return "ok"


@app2.post("/calc")
def calc():
    return str(eval(request.form["expr"]))  # DEV:py-eval


def orders_for(name):
    return Order.objects.raw(f"SELECT * FROM orders WHERE name = '{name}'")  # DEV:py-django-raw


def legacy_ctx():
    return ssl._create_unverified_context()  # DEV:py-unverified-ctx


def legacy_proto():
    return ssl.SSLContext(ssl.PROTOCOL_TLSv1)  # DEV:py-tls10
""",
    "svc/src/more.ts": """import { exec } from "child_process";
import express from "express";
import cors from "cors";
import libxmljs from "libxmljs";
import jwt from "jsonwebtoken";
import crypto from "crypto";
export const more = express.Router();
more.use(cors({ origin: "*", credentials: true })); // DEV:ts-cors-wildcard

more.post("/convert", (req, res) => {
  exec(`convert ${req.body.input} out.png`, (err) => res.json({ ok: !err })); // DEV:ts-exec
});

more.post("/xml", (req, res) => {
  const doc = libxmljs.parseXml(req.body.xml, { noent: true }); // DEV:ts-libxml-noent
  res.json({ root: doc.root()?.name() });
});

export function hashPassword(pw: string, salt: string): string {
  return crypto.pbkdf2Sync(pw, salt, 1000, 32, "sha256").toString("hex"); // DEV:ts-pbkdf2-iter
}

export function issue(sub: string): string {
  return jwt.sign({ sub }, "hardcoded-signing-secret-1234", { expiresIn: "1h" }); // DEV:ts-jwt-hardcoded
}

const IV = Buffer.from("0123456789abcdef");
export function enc(key: Buffer, data: Buffer): Buffer {
  const c = crypto.createCipheriv("aes-256-cbc", key, IV); // DEV:ts-static-iv
  return Buffer.concat([c.update(data), c.final()]);
}
""",
    "py/settings.py": """SECRET_KEY = __import__("os").environ["DJANGO_SECRET_KEY"]
DEBUG = True  # DEV:py-django-debug
ALLOWED_HOSTS = ["app.example.invalid"]
""",
    "k8s/root.yaml": """apiVersion: apps/v1
kind: Deployment
metadata:
  name: rooted
spec:
  template:
    spec:
      securityContext:
        runAsUser: 0  # DEV:k8s-run-as-root-user
      containers:
        - name: app
          image: registry.example.invalid/app:1.0.0
          securityContext:
            readOnlyRootFilesystem: true
            allowPrivilegeEscalation: false
""",
    "k8s/container.yaml": """apiVersion: apps/v1
kind: Deployment
metadata:
  name: plain
spec:
  template:
    spec:
      containers:
        - name: app  # DEV:k8s-container-root
          image: registry.example.invalid/app:1.0.0
          securityContext:
            readOnlyRootFilesystem: true
            allowPrivilegeEscalation: false
        - name: sidecar
          image: registry.example.invalid/sidecar:1.0.0
          securityContext:
            privileged: true  # DEV:k8s-privileged
            readOnlyRootFilesystem: true
          volumeMounts:
            - name: sock
              mountPath: /var/run/docker.sock
      volumes:
        - name: sock
          hostPath:
            path: /var/run/docker.sock  # DEV:k8s-hostpath-sock
""",
    "k8s/hardened.yaml": """apiVersion: apps/v1
kind: Deployment
metadata:
  name: hardened
spec:
  template:
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: app  # NEG:k8s-pod-level-nonroot
          image: registry.example.invalid/app:1.0.0
          securityContext:
            readOnlyRootFilesystem: true
            allowPrivilegeEscalation: false
            capabilities:
              drop: ["ALL"]
""",
    "k8s/extra.yaml": """apiVersion: apps/v1
kind: Deployment
metadata:
  name: extra
spec:
  template:
    spec:
      securityContext:
        runAsNonRoot: true
      containers:
        - name: agent
          image: registry.example.invalid/agent:2.1.0
          env:
            - name: DB_PASSWORD
              value: "Pl4inTextPassw0rd"  # DEV:k8s-env-secret
            - name: DB_PASSWORD_REF
              valueFrom:
                secretKeyRef:
                  name: db
                  key: password
            - name: LOG_LEVEL
              value: "info"  # NEG:k8s-env-plain
          securityContext:
            capabilities:
              add: ["SYS_ADMIN"]  # DEV:k8s-capability
          volumeMounts:
            - name: host-etc
              mountPath: /host/etc
      volumes:
        - name: host-etc
          hostPath:
            path: /etc  # DEV:k8s-hostpath-etc
        - name: cache
          hostPath:
            path: /var/cache/agent  # NEG:k8s-hostpath-cache
""",
    "docker/Dockerfile": """FROM node:latest AS build  # DEV:docker-latest
WORKDIR /app
RUN curl -fsSL https://get.example.invalid/install.sh | sh  # DEV:docker-curl-sh
ADD https://downloads.example.invalid/tool.tar.gz /opt/tool.tar.gz  # DEV:docker-add-url
ENV API_TOKEN=s3cr3tvalue123  # DEV:docker-env-secret
RUN chmod 777 /app  # DEV:docker-chmod
COPY . .
RUN npm ci

FROM gcr.io/distroless/nodejs22-debian12@sha256:0000000000000000000000000000000000000000000000000000000000000000  # NEG:docker-digest
COPY --from=build /app /app
USER 10001
CMD ["/app/server.js"]
""",
    "docker/hardened.Dockerfile": """FROM python:3.12-slim AS base  # NEG:docker-tag
FROM base AS final  # NEG:docker-stage-alias
ENV APP_ENV=production  # NEG:docker-env
RUN chmod 0755 /usr/local/bin  # NEG:docker-chmod
USER 10001
""",
    "infra/main.tf": """resource "aws_security_group" "admin" {
  name   = "admin"
  vpc_id = var.vpc_id

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"] # DEV:tf-sg-open
  }
}

resource "aws_s3_bucket" "exports" {
  bucket = "exports-example-invalid"
}

resource "aws_s3_bucket_acl" "exports" {
  bucket = aws_s3_bucket.exports.id
  acl    = "public-read" # DEV:tf-s3-public
}

resource "aws_security_group" "web" {
  name   = "web"
  vpc_id = var.vpc_id

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"] # NEG:tf-sg-https
  }
}

resource "aws_lb_listener" "redirect" {
  load_balancer_arn = var.lb_arn
  port              = 80
  protocol          = "HTTP" # NEG:tf-lb-redirect

  default_action {
    type = "redirect"
    redirect {
      port        = "443"
      protocol    = "HTTPS"
      status_code = "HTTP_301"
    }
  }
}

resource "aws_lb_listener" "web" {
  load_balancer_arn = var.lb_arn
  port              = 80
  protocol          = "HTTP" # DEV:tf-lb-http

  default_action {
    type             = "forward"
    target_group_arn = var.tg_arn
  }
}
""",
}


def marker_lines(prefix: str) -> dict[str, tuple[str, int]]:
    """``{id: (path, line)}`` of every ``<prefix>:<id>`` marker."""
    import re

    out: dict[str, tuple[str, int]] = {}
    for rel, text in FILES.items():
        for n, line in enumerate(text.splitlines(), 1):
            for m in re.finditer(rf"{prefix}:([a-z0-9-]+)", line):
                out[m.group(1)] = (rel, n)
    return out
