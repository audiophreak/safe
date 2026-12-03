"""Browser (Playwright over CDP) and OWASP ZAP adapters for isolated replicas (M6; owner-authorized tools).

Both tools run **only inside the replica's ``--internal`` network**, in SAFE-owned containers with the
hardened ``container_i2`` profile. The containers are:

* created from receipt-verified tool images (:mod:`safe_framework.runtime.tools`), never pulled;
* recorded in the environment inventory before they exist, and statically verified (no published
  port, internal network only, non-root, no capabilities, read-only root, limits) before they start;
* egress-checked from inside (no default route; direct-IP connections fail) before any target
  traffic. A failed check aborts the action;
* removed after every action and verified absent.

**Browser.** ``chromium-headless-shell`` listens for DevTools on ``127.0.0.1:9222`` *inside* its
container. SAFE reaches it through the loopback relay (``docker exec``) and drives it with Playwright's
``connect_over_cdp``. Page JavaScript cannot reach the DevTools socket: Chrome rejects WebSocket
upgrades that carry an ``Origin`` header. Besides the network containment:

* Chrome resolves only the target's names (``--host-resolver-rules``);
* every request whose origin is not the authorized one is aborted by a Playwright route and recorded;
* service workers and downloads are blocked;
* HTTPS trusts only the environment's leaf key (``--ignore-certificate-errors-spki-list`` with the
  environment's SPKI pin). This is explicit, per-environment trust; global verification is not disabled.

**ZAP.** One container runs ZAP's automation framework (``-cmd -silent``: no update checks, no
telemetry) with a plan **built by SAFE**, never by a model or the target. ``baseline`` contains
``requestor``, ``spider`` (forms neither processed nor posted) and ``passiveScan-wait`` only. An
``activeScan`` job exists only in ``active`` mode, which only the P3 ``zap.active_scan`` operation
can request; :func:`build_zap_plan` refuses any other combination. ZAP does not validate the
replica's certificate (its design); it can only reach the replica's internal network.
"""

from __future__ import annotations

import contextlib
import json
import re
import secrets
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import urlsplit

import httpx

from safe_framework.errors import PrerequisiteMissing, SafeError
from safe_framework.runtime import tools as runtime_tools
from safe_framework.runtime.isolation import Check, ContainerSpec, Limits, probe_from, verify_container
from safe_framework.runtime.relay import TOKEN_HEADER, Relay

if TYPE_CHECKING:
    from safe_framework.runtime.environment import EnvironmentManager
    from safe_framework.runtime.spec import RuntimeSpec

BROWSER_LIMITS = Limits(memory_mb=1024, cpus=1.0, pids=512, tmpfs_mb=256, nofile=4096)
ZAP_LIMITS = Limits(memory_mb=1536, cpus=1.0, pids=512, tmpfs_mb=512, nofile=4096)
ZAP_HEAP_MB = 768
CHROME = "/usr/bin/chromium-headless-shell"
JAVA = "/usr/lib/jvm/default-jvm/bin/java"
ZAP_JAR = "/opt/zap/zap-2.17.0.jar"
MAX_REPORT_BYTES = 8 * 1024 * 1024

# ZAP plugin ids → SAFE finding classes (others keep a zap_<id> class)
ZAP_CLASS = {
    "40012": "reflected_xss",
    "40014": "stored_xss",
    "40026": "dom_xss",
    "10038": "missing_security_headers",
    "10021": "missing_security_headers",
    "10020": "missing_security_headers",
    "10028": "open_redirect",
    "20019": "open_redirect",
    "40046": "server_side_request_forgery",
    "10023": "information_disclosure",
    "10027": "information_disclosure",
    "90022": "information_disclosure",
}
ZAP_RISK = {"3": "high", "2": "medium", "1": "low", "0": "info"}


class ToolContainmentFailed(SafeError):
    code = "tool_containment_failed"


class ToolUnavailable(PrerequisiteMissing):
    code = "tool_unavailable"


def playwright_available() -> tuple[bool, str]:
    try:
        import playwright.sync_api  # noqa: F401
    except ImportError:
        return False, "Playwright is not installed (safe-assessment-framework[browser])"
    return True, "installed"


def origin_of(url: str) -> str:
    p = urlsplit(url)
    port = p.port or {"http": 80, "https": 443}.get(p.scheme, 0)
    return f"{p.scheme}://{(p.hostname or '').lower()}:{port}"


@dataclass
class ToolRuntime:
    """Tool containers for one environment; one container per action, always removed afterwards."""

    mgr: EnvironmentManager
    env_id: str
    spec: RuntimeSpec
    assessment_id: str
    session_id: str
    launched: list[dict[str, Any]] = field(default_factory=list)

    @property
    def prefix(self) -> str:
        from safe_framework.runtime.environment import prefix_of

        return prefix_of(self.env_id)

    @property
    def network(self) -> str:
        return f"{self.prefix}-int"

    def status(self) -> dict[str, Any]:
        st = {t["tool"]: t for t in runtime_tools.status(self.mgr.engine.layout, self.mgr.docker)}
        ok, why = playwright_available()
        return {
            "browser": st["safe-browser"]["available"] and ok,
            "browser_reason": st["safe-browser"]["reason"] if ok else why,
            "zap": st["safe-zap"]["available"],
            "zap_reason": st["safe-zap"]["reason"],
        }

    # ------------------------------------------------------------------ container lifecycle
    def _create_verified(self, cs: ContainerSpec) -> tuple[str, list[Check]]:
        cid = self.mgr._start(self.env_id, cs, start=False)
        checks = verify_container(self.mgr.docker.inspect(cid) or {}, cs, internal_networks={self.network})
        self.launched.append(
            {"name": cs.name, "role": cs.labels.get("safe.role"), "static": [c.__dict__ for c in checks]}
        )
        bad = [c.name for c in checks if not c.ok]
        if bad:
            self._remove(cs.name, cid)
            raise ToolContainmentFailed(f"{cs.name}: static isolation check failed ({', '.join(bad)})")
        return cid, checks

    def _remove(self, name: str, cid: str) -> bool:
        d = self.mgr.docker
        if d.owned(cid, "container", self.env_id) is not None:
            d.run(["rm", "--force", cid], check=False, timeout=60)
        absent = d.inspect(cid) is None
        if absent:
            self.mgr._mark_destroyed(self.env_id, name, cid)
        return absent

    def _labels(self, role: str) -> dict[str, str]:
        return self.mgr.labels(self.env_id, self.assessment_id, self.session_id, role)

    # ------------------------------------------------------------------ browser
    def _chrome_args(self, spki: str | None) -> list[str]:
        names = [self.spec.url_host, self.spec.target_service.alias]
        excludes = ", ".join(f"EXCLUDE {n}" for n in dict.fromkeys(names))
        args = [
            "--headless",
            "--no-sandbox",  # the hardened container is the sandbox (no user namespaces without capabilities)
            "--disable-gpu",
            "--remote-debugging-address=127.0.0.1",
            "--remote-debugging-port=9222",
            "--user-data-dir=/tmp/profile",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-sync",
            "--disable-default-apps",
            "--disable-extensions",
            "--disable-domain-reliability",
            "--disable-breakpad",
            "--no-pings",
            "--metrics-recording-only",
            "--disable-features=Translate,OptimizationHints,MediaRouter,AutofillServerCommunication,"
            "CertificateTransparencyComponentUpdater,InterestFeedContentSuggestions,HttpsUpgrades,"
            "HttpsFirstBalancedModeAutoEnable,HttpsFirstModeV2ForEngagedSites",
            f"--host-resolver-rules=MAP * ~NOTFOUND, {excludes}",
        ]
        if spki:
            args.append(f"--ignore-certificate-errors-spki-list={spki}")
        return [*args, "about:blank"]

    @contextlib.contextmanager
    def browser(self) -> Iterator[Any]:
        ok, why = playwright_available()
        if not ok:
            raise ToolUnavailable(why)
        image = runtime_tools.image_for(self.mgr.engine.layout, self.mgr.docker, "safe-browser")
        spki = None
        if self.spec.tls is not None:
            creds = json.loads(self.mgr.row(self.env_id)["credentials_json"] or "{}").get("tls") or {}
            spki = creds.get("spki_sha256_b64")
            if not spki:
                raise ToolUnavailable("browser HTTPS needs SAFE's test CA (tls.mode safe_test_ca) in M6")
        name = f"{self.prefix}-browser-{secrets.token_hex(3)}"
        cs = ContainerSpec(
            name,
            image,
            [self.network],
            self._labels("browser"),
            BROWSER_LIMITS,
            env={"HOME": "/tmp"},  # noqa: S108 - in-container tmpfs
            entrypoint=CHROME,
            command=self._chrome_args(spki),
            shm_mb=256,
        )
        cid, _ = self._create_verified(cs)
        relay: Relay | None = None
        pw = None
        try:
            self.mgr.docker.run(["start", cid], timeout=30)
            egress = probe_from(self.mgr.docker, cid)
            self.launched[-1]["egress"] = [c.__dict__ for c in egress]
            if not all(c.ok for c in egress):
                raise ToolContainmentFailed(
                    "browser container egress check failed: " + ", ".join(c.name for c in egress if not c.ok)
                )
            relay = Relay(
                self.mgr.docker.exe, cid, "127.0.0.1", 9222, env=self.mgr.docker._env(), transport="tcp_token"
            ).start()
            ws = _wait_cdp(relay.listen_port, relay.token)
            from playwright.sync_api import sync_playwright

            pw = sync_playwright().start()
            browser = pw.chromium.connect_over_cdp(ws, timeout=20_000, headers={TOKEN_HEADER: relay.token})
            try:
                yield browser
            finally:
                with contextlib.suppress(Exception):
                    browser.close()
        finally:
            if pw is not None:
                with contextlib.suppress(Exception):
                    pw.stop()
            if relay is not None:
                relay.stop()
            self.launched[-1]["removed"] = self._remove(name, cid)

    def visit(
        self,
        url: str,
        *,
        timeout_ms: int = 15_000,
        canary_var: str | None = None,
    ) -> dict[str, Any]:
        """Load one URL of the authorized origin; abort and record every other request."""
        allowed = origin_of(self.spec.logical_origin)
        if origin_of(url) != allowed:
            raise ToolContainmentFailed("browser navigation outside the authorized origin refused")
        requested: list[dict[str, Any]] = []
        blocked: list[str] = []
        console: list[str] = []
        dialogs: list[str] = []
        with self.browser() as browser:
            ctx = browser.new_context(
                ignore_https_errors=False, service_workers="block", accept_downloads=False, java_script_enabled=True
            )
            try:

                def route(r: Any) -> None:
                    u = r.request.url
                    if u.startswith(("http://", "https://")) and origin_of(u) == allowed:
                        requested.append({"url": u[:300], "method": r.request.method})
                        r.continue_()
                    else:
                        blocked.append(u[:300])
                        r.abort()

                ctx.route("**/*", route)
                page = ctx.new_page()
                page.on("console", lambda m: console.append(m.text[:300]) if len(console) < 50 else None)

                def on_dialog(d: Any) -> None:
                    dialogs.append(d.message[:200])
                    d.dismiss()

                page.on("dialog", on_dialog)
                started = time.monotonic()
                resp = page.goto(url, wait_until="load", timeout=timeout_ms)
                page.wait_for_timeout(300)
                executed = bool(page.evaluate(f"() => window[{json.dumps(canary_var)}] === 1")) if canary_var else None
                headers = resp.headers if resp is not None else {}
                cookies = [{k: c.get(k) for k in ("name", "secure", "httpOnly", "sameSite")} for c in ctx.cookies()]
                tls = None
                if resp is not None and url.startswith("https://"):
                    sd = resp.security_details() or {}
                    tls = {k: sd.get(k) for k in ("protocol", "subjectName", "issuer", "validTo")}
                return {
                    "url": url,
                    "final_url": page.url[:300],
                    "status": resp.status if resp is not None else None,
                    "title": page.title()[:200],
                    "content_type": headers.get("content-type"),
                    "csp": headers.get("content-security-policy"),
                    "requests": requested[:100],
                    "blocked_requests": blocked[:100],
                    "console": console,
                    "dialogs": dialogs,
                    "cookies": cookies[:50],
                    "canary_executed": executed,
                    "tls": tls,
                    "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
                }
            finally:
                with contextlib.suppress(Exception):
                    ctx.close()

    # ------------------------------------------------------------------ ZAP
    def zap(self, mode: Literal["baseline", "active"], *, max_minutes: int, rate: float) -> dict[str, Any]:
        image = runtime_tools.image_for(self.mgr.engine.layout, self.mgr.docker, "safe-zap")
        plan = build_zap_plan(self.spec, mode, max_minutes=max_minutes, rate=rate)
        name = f"{self.prefix}-zap-{secrets.token_hex(3)}"
        cs = ContainerSpec(
            name,
            image,
            [self.network],
            self._labels("zap"),
            ZAP_LIMITS,
            env={"HOME": "/tmp", "SAFE_ZAP_PLAN": json.dumps(plan)},  # noqa: S108 - in-container tmpfs
            entrypoint="sh",
            command=["-c", ZAP_SCRIPT],
        )
        cid, _ = self._create_verified(cs)
        started = time.monotonic()
        try:
            r = self.mgr.docker.run(["start", "--attach", cid], check=False, timeout=max_minutes * 60 + 150)
        finally:
            self.launched[-1]["removed"] = self._remove(name, cid)
        return parse_zap_output(r.stdout, plan, elapsed=time.monotonic() - started)


def _wait_cdp(port: int, token: str, timeout: float = 20.0) -> str:
    """DevTools endpoint through the token-checked relay; the WebSocket URL is rewritten to the relay port."""
    end = time.monotonic() + timeout
    last = ""
    with httpx.Client(trust_env=False, timeout=3.0) as c:
        while time.monotonic() < end:
            try:
                r = c.get(
                    f"http://127.0.0.1:{port}/json/version", headers={"Host": "127.0.0.1:9222", TOKEN_HEADER: token}
                )
                if r.status_code == 200:
                    ws = str(r.json()["webSocketDebuggerUrl"])
                    path = urlsplit(ws).path
                    if not path.startswith("/devtools/browser/"):
                        raise ToolContainmentFailed("unexpected DevTools endpoint")
                    return f"ws://127.0.0.1:{port}{path}"
                last = f"HTTP {r.status_code}"
            except (httpx.HTTPError, ValueError, KeyError) as exc:
                last = exc.__class__.__name__
            time.sleep(0.3)
    raise ToolUnavailable(f"browser DevTools endpoint did not come up ({last})")


ZAP_SCRIPT = (
    r"""
r() { printf 'SAFE-CHECK %s %s\n' "$1" "$2"; }
routes="$(awk 'NR>1 && $2=="00000000"' /proc/net/route | wc -l | tr -d ' ')"; r default_routes "$routes"
nc -w 3 1.1.1.1 80 </dev/null >/dev/null 2>&1; ip=$?; r egress_ip "$ip"
if [ "$routes" != "0" ] || [ "$ip" = "0" ]; then echo "SAFE-ABORT egress possible"; exit 97; fi
printf '%s' "$SAFE_ZAP_PLAN" > /tmp/plan.yaml && mkdir -p /tmp/out /tmp/zaphome
"$SAFE_JAVA" -Xmx${SAFE_ZAP_HEAP}m -XX:+UseSerialGC -Djava.awt.headless=true -jar "$SAFE_ZAP_JAR" \
  -cmd -silent -dir /tmp/zaphome -autorun /tmp/plan.yaml > /tmp/zap.out 2>&1
echo "SAFE-ZAP-RC $?"
tail -c 2000 /tmp/zap.out | sed 's/^/SAFE-ZAP-LOG /'
echo "===SAFE-ZAP-REPORT==="
cat /tmp/out/report.json 2>/dev/null
""".replace("$SAFE_JAVA", JAVA)
    .replace("$SAFE_ZAP_JAR", ZAP_JAR)
    .replace("${SAFE_ZAP_HEAP}", str(ZAP_HEAP_MB))
)


def build_zap_plan(
    spec: RuntimeSpec, mode: Literal["baseline", "active"], *, max_minutes: int, rate: float
) -> dict[str, Any]:
    """SAFE-built automation plan. Only ``active`` mode contains an ``activeScan`` job."""
    if mode not in ("baseline", "active"):
        raise ValueError("unknown ZAP mode")
    origin = spec.logical_origin
    minutes = max(1, min(int(max_minutes), 10))
    jobs: list[dict[str, Any]] = [
        {
            "type": "requestor",
            "name": "seed-endpoints",
            "requests": [{"url": origin + ep, "method": "GET"} for ep in spec.endpoints[:50]],
        },
        {
            "type": "spider",
            "parameters": {
                "context": "safe",
                "maxDuration": 1,
                "maxDepth": 3,
                "maxChildren": 20,
                "threadCount": 1,
                "processForm": False,
                "postForm": False,
                "acceptCookies": False,
            },
        },
        {"type": "passiveScan-wait", "parameters": {"maxDuration": 1}},
    ]
    if mode == "active":
        jobs.append(
            {
                "type": "activeScan",
                "parameters": {
                    "context": "safe",
                    "maxScanDurationInMins": minutes,
                    "maxRuleDurationInMins": 1,
                    "threadPerHost": 1,
                    "delayInMs": int(1000 / max(rate, 0.1)),
                },
                "policyDefinition": {"defaultStrength": "low", "defaultThreshold": "medium"},
            }
        )
    jobs.append(
        {
            "type": "report",
            "parameters": {"template": "traditional-json", "reportDir": "/tmp/out", "reportFile": "report"},  # noqa: S108
        }
    )
    plan = {
        "env": {
            "contexts": [{"name": "safe", "urls": [origin + "/"], "includePaths": [re.escape(origin) + "(/.*)?"]}],
            "parameters": {"failOnError": True, "failOnWarning": False, "progressToStdout": False},
        },
        "jobs": jobs,
    }
    assert_plan_mode(plan, mode)
    return plan


def assert_plan_mode(plan: dict[str, Any], mode: str) -> None:
    """Defence in depth: a passive plan must never contain active jobs (scanner, fuzzer, scripts)."""
    active_types = {"activeScan", "activeScan-config", "activeScan-policy", "fuzz", "script", "openapi", "graphql"}
    types = {j.get("type") for j in plan.get("jobs", [])}
    if mode != "active" and types & active_types:
        raise ToolContainmentFailed(f"passive ZAP plan contains active jobs: {sorted(types & active_types)}")
    allowed = {"requestor", "spider", "passiveScan-wait", "report"} | ({"activeScan"} if mode == "active" else set())
    if not types <= allowed:
        raise ToolContainmentFailed(f"ZAP plan contains unsupported jobs: {sorted(types - allowed)}")
    for j in plan.get("jobs", []):
        if j.get("type") == "spider" and (j["parameters"].get("postForm") or j["parameters"].get("processForm")):
            raise ToolContainmentFailed("ZAP spider must not submit forms")


def parse_zap_output(stdout: str, plan: dict[str, Any], *, elapsed: float) -> dict[str, Any]:
    head, sep, report_raw = stdout.partition("===SAFE-ZAP-REPORT===")
    found = re.finditer(r"^SAFE-CHECK (\S+) (\S*)$", head, re.MULTILINE)
    checks = {m.group(1): m.group(2) for m in found}
    rc_m = re.search(r"^SAFE-ZAP-RC (\d+)$", head, re.MULTILINE)
    log_tail = "\n".join(line[14:] for line in head.splitlines() if line.startswith("SAFE-ZAP-LOG "))[-2000:]
    out: dict[str, Any] = {
        "egress_checks": checks,
        "aborted": "SAFE-ABORT" in head,
        "zap_exit_code": int(rc_m.group(1)) if rc_m else None,
        "elapsed_seconds": round(elapsed, 1),
        "jobs": [j["type"] for j in plan["jobs"]],
        "log_tail": log_tail,
        "alerts": [],
        "report": None,
    }
    if out["aborted"]:
        raise ToolContainmentFailed("ZAP container egress check failed; scan not run")
    if not sep or not report_raw.strip():
        return out
    if len(report_raw) > MAX_REPORT_BYTES:
        raise SafeError("ZAP report exceeds the size limit")
    try:
        rep = json.loads(report_raw)
    except json.JSONDecodeError:
        return {**out, "report": "unparseable"}
    alerts: list[dict[str, Any]] = []
    for site in rep.get("site") or []:
        for a in site.get("alerts") or []:
            inst = [
                {
                    "uri": str(i.get("uri", ""))[:300],
                    "method": str(i.get("method", ""))[:10],
                    "param": str(i.get("param", ""))[:100],
                    "evidence": str(i.get("evidence", ""))[:200],
                }
                for i in (a.get("instances") or [])[:20]
            ]
            alerts.append(
                {
                    "plugin_id": str(a.get("pluginid", ""))[:10],
                    "name": str(a.get("alert") or a.get("name") or "")[:200],
                    "risk": ZAP_RISK.get(str(a.get("riskcode")), "info"),
                    "confidence": str(a.get("confidence", ""))[:5],
                    "cwe": str(a.get("cweid", ""))[:10],
                    "wasc": str(a.get("wascid", ""))[:10],
                    "count": int(a.get("count") or len(inst) or 0),
                    "instances": inst,
                }
            )
    out["alerts"] = alerts[:200]
    out["report"] = {"zap_version": str(rep.get("@version", ""))[:20], "generated": str(rep.get("@generated", ""))[:60]}
    return out


def zap_findings(alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Scanner-reported (suspected) findings; locations are paths of the authorized origin."""
    out: list[dict[str, Any]] = []
    for a in alerts:
        pid = a["plugin_id"] if re.fullmatch(r"[0-9]{1,8}", a["plugin_id"]) else "0"
        fclass = ZAP_CLASS.get(pid, f"zap_{pid}")
        locs = {urlsplit(i["uri"]).path or "/" for i in a["instances"]} or {"/"}
        for loc in sorted(locs)[:10]:
            param = next((i["param"] for i in a["instances"] if (urlsplit(i["uri"]).path or "/") == loc), "")
            out.append(
                {
                    "finding_class": fclass,
                    "location": f"{loc}?{param}" if param else loc,
                    "title": f"ZAP {pid}: {a['name']}"[:300],
                    "severity": a["risk"],
                    "cwe": a["cwe"],
                    "scanner": "zap",
                    "confidence": a["confidence"],
                }
            )
    return out
