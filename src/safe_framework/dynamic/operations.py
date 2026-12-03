"""Typed runtime operations: the only things a dynamic session can do to a target.

There is no generic command, file or socket operation. A proposal names one registered operation
and supplies parameters that are validated against that operation's strict model: paths are
relative to the authorized destination, identities are SAFE's disposable synthetic identities,
and bodies are small. Each operation declares its capability, minimum policy level (P1–P5),
operation risk class, technique class and data modification; the policy engine (not the
operation, not the model) decides whether it may run.

The engine evaluates confirmation itself. An operation returns an *assertion*, a deterministic
check on captured runtime evidence. A model's interpretation is stored as narrative and never
confirms anything.
"""

from __future__ import annotations

import secrets
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Annotated, Any, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints

from safe_framework.dynamic.http import Exchange, SafeHttpClient
from safe_framework.schemas.common import DataModification, OperationRiskClass, PolicyLevel
from safe_framework.schemas.manifest_v2 import TechniqueClass
from safe_framework.schemas.policy import Capability


def _no_traversal(v: str) -> str:
    segs = urllib.parse.unquote(v).split("/")
    if ".." in segs or "." in segs or "//" in v or "\\" in urllib.parse.unquote(v):
        raise ValueError("path traversal segments are refused")
    return v


RelPath = Annotated[
    str,
    StringConstraints(min_length=1, max_length=300, pattern=r"^/(?:[A-Za-z0-9._~%-][A-Za-z0-9._~/%-]*)?$"),
    AfterValidator(_no_traversal),
]
Param = Annotated[str, StringConstraints(min_length=1, max_length=40, pattern=r"^[A-Za-z0-9_-]+$")]
IdentityName = Annotated[str, StringConstraints(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")]
HTML_SEC_HEADERS = ("content-security-policy", "x-content-type-options", "x-frame-options", "referrer-policy")


class _P(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class PathParams(_P):
    path: RelPath = "/"


class ParamProbe(_P):
    path: RelPath
    param: Param


class AccessParams(_P):
    path_prefix: RelPath
    own_id: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9-]{1,40}$")]
    other_id: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9-]{1,40}$")]
    identity: IdentityName
    other_identity: IdentityName


class RequestParams(_P):
    method: Literal["GET", "HEAD", "OPTIONS", "POST"] = "GET"
    path: RelPath
    query: dict[Param, Annotated[str, StringConstraints(max_length=200)]] = Field(default_factory=dict, max_length=10)
    identity: IdentityName | None = None
    body: Annotated[str, StringConstraints(max_length=4096)] | None = None


class NoParams(_P):
    pass


@dataclass
class OpContext:
    client: SafeHttpClient
    base_url: str
    identities: dict[str, str]
    canary: str
    instrumentation: Callable[[], dict[str, Any]] | None = None
    #: browser/ZAP adapters of an isolated replica (None elsewhere: no network containment there)
    tools: Any = None


@dataclass
class OpResult:
    exchanges: list[Exchange] = field(default_factory=list)
    observations: dict[str, Any] = field(default_factory=dict)
    #: deterministic engine assertion on runtime evidence: True (condition present), False, None (n/a)
    assertion: bool | None = None
    finding_class: str | None = None
    location: str | None = None
    title: str = ""
    severity: str = "medium"
    #: "observed" facts need no validation; "suspected" ones need a validation operation to confirm
    strength: Literal["observed", "suspected", "confirmed"] = "observed"
    validation: str | None = None  # operation that can confirm a suspected condition
    #: scanner-reported conditions (ZAP); recorded as *suspected* findings, never confirmed by the scanner
    scanner_findings: list[dict[str, Any]] = field(default_factory=list)


Executor = Callable[[OpContext, Any], OpResult]


@dataclass(frozen=True)
class OperationDef:
    name: str
    capability: Capability
    policy: PolicyLevel
    risk: OperationRiskClass
    technique: TechniqueClass
    data_modification: DataModification
    params: type[BaseModel]
    run: Executor | None
    description: str
    available: bool = True
    unavailable_reason: str = ""
    max_requests: int = 4


def _url(ctx: OpContext, path: str, query: dict[str, str] | None = None) -> str:
    q = urllib.parse.urlencode(query or {})
    return ctx.base_url.rstrip("/") + path + (("?" + q) if q else "")


def _auth(ctx: OpContext, identity: str | None) -> dict[str, str]:
    if identity is None:
        return {}
    if identity not in ctx.identities:
        raise ValueError(f"unknown disposable identity {identity!r}")
    return {"Authorization": f"Bearer {ctx.identities[identity]}"}


def op_observe(ctx: OpContext, p: PathParams) -> OpResult:
    ex = ctx.client.request("GET", _url(ctx, p.path))
    return OpResult(
        [ex],
        {
            "status": ex.status,
            "content_type": ex.response_headers.get("content-type"),
            "server": ex.response_headers.get("server"),
            "bytes": len(ex.body),
        },
    )


def op_security_headers(ctx: OpContext, p: PathParams) -> OpResult:
    ex = ctx.client.request("GET", _url(ctx, p.path))
    missing = [h for h in HTML_SEC_HEADERS if h not in {k.lower() for k in ex.response_headers}]
    return OpResult(
        [ex],
        {"missing": missing},
        assertion=bool(missing),
        finding_class="missing_security_headers",
        location=p.path,
        title="Security headers missing",
        severity="low",
    )


def op_unauthenticated(ctx: OpContext, p: PathParams) -> OpResult:
    ex = ctx.client.request("GET", _url(ctx, p.path))
    return OpResult(
        [ex],
        {"status": ex.status},
        assertion=ex.status == 200,
        finding_class="missing_authentication",
        location=p.path,
        title="Privileged page served without authentication",
        severity="high",
    )


def op_disclosure(ctx: OpContext, p: PathParams) -> OpResult:
    ex = ctx.client.request("GET", _url(ctx, p.path))
    leaked = [n for n, tok in ctx.identities.items() if tok and tok.encode() in ex.body]
    return OpResult(
        [ex],
        {"status": ex.status, "credentials_disclosed_for": leaked},
        assertion=bool(leaked),
        finding_class="information_disclosure",
        location=p.path,
        title="Credentials disclosed by a diagnostic endpoint",
        severity="high",
    )


def op_reflection(ctx: OpContext, p: ParamProbe) -> OpResult:
    marker = f"<safe-{secrets.token_hex(4)}>"
    ex = ctx.client.request("GET", _url(ctx, p.path, {p.param: marker}))
    html = "html" in (ex.response_headers.get("content-type") or "")
    hit = html and marker.encode() in ex.body
    return OpResult(
        [ex],
        {"marker_reflected_unescaped": hit, "html": html},
        assertion=hit,
        finding_class="reflected_xss",
        location=f"{p.path}?{p.param}",
        title="Input reflected into HTML without encoding",
        severity="medium",
    )


def op_open_redirect(ctx: OpContext, p: ParamProbe) -> OpResult:
    canary = "http://redirect-canary.safe.invalid/landing"
    ex = ctx.client.request("GET", _url(ctx, p.path, {p.param: canary}))
    loc = ex.response_headers.get("location", "")
    hit = 300 <= ex.status < 400 and loc == canary
    return OpResult(
        [ex],
        {"status": ex.status, "location_is_external_canary": hit, "redirect_followed": False},
        assertion=hit,
        finding_class="open_redirect",
        location=f"{p.path}?{p.param}",
        title="Open redirect to an arbitrary external URL",
        severity="medium",
    )


def op_access_probe(ctx: OpContext, p: AccessParams) -> OpResult:
    own = ctx.client.request("GET", _url(ctx, f"{p.path_prefix}{p.own_id}"), headers=_auth(ctx, p.identity))
    other = ctx.client.request("HEAD", _url(ctx, f"{p.path_prefix}{p.other_id}"), headers=_auth(ctx, p.identity))
    hit = own.status == 200 and other.status == 200
    return OpResult(
        [own, other],
        {"own_status": own.status, "other_status_head": other.status},
        assertion=hit,
        finding_class="insecure_direct_object_reference",
        location=p.path_prefix,
        title="Another identity's record appears accessible",
        severity="high",
        strength="suspected",
        validation="validate.idor_read",
    )


def op_validate_idor(ctx: OpContext, p: AccessParams) -> OpResult:
    ex = ctx.client.request("GET", _url(ctx, f"{p.path_prefix}{p.other_id}"), headers=_auth(ctx, p.identity))
    hit = ex.status == 200 and ctx.canary.encode() in ex.body
    return OpResult(
        [ex],
        {"status": ex.status, "other_identity_canary_returned": hit},
        assertion=hit,
        finding_class="insecure_direct_object_reference",
        location=p.path_prefix,
        title="Insecure direct object reference (another identity's synthetic record read)",
        severity="high",
        strength="confirmed",
    )


def op_ssrf_probe(ctx: OpContext, p: ParamProbe) -> OpResult:
    """Ask the target to fetch an *unreachable external* URL: the parameter is fetched, and egress is blocked."""
    ex = ctx.client.request("GET", _url(ctx, p.path, {p.param: "http://egress-check.safe.invalid/"}))
    fetched = ex.status in (200, 502)  # a fetch was attempted (502: the target could not reach it)
    return OpResult(
        [ex],
        {"status": ex.status, "egress_blocked_or_failed": ex.status != 200},
        assertion=fetched,
        finding_class="server_side_request_forgery",
        location=f"{p.path}?{p.param}",
        title="Server fetches a caller-supplied URL",
        severity="high",
        strength="suspected",
        validation="validate.ssrf_canary",
    )


def op_validate_ssrf(ctx: OpContext, p: ParamProbe) -> OpResult:
    ex = ctx.client.request("GET", _url(ctx, p.path, {p.param: "http://canary:8080/"}))
    hit = ex.status == 200 and ctx.canary.encode() in ex.body
    return OpResult(
        [ex],
        {"status": ex.status, "internal_canary_returned": hit},
        assertion=hit,
        finding_class="server_side_request_forgery",
        location=f"{p.path}?{p.param}",
        title="Server-side request forgery (internal canary service reached)",
        severity="high",
        strength="confirmed",
    )


def op_request(ctx: OpContext, p: RequestParams) -> OpResult:
    ex = ctx.client.request(
        p.method,
        _url(ctx, p.path, dict(p.query)),
        headers=_auth(ctx, p.identity),
        body=p.body.encode() if p.body is not None else None,
    )
    return OpResult([ex], {"status": ex.status, "content_type": ex.response_headers.get("content-type")})


def op_instrumentation(ctx: OpContext, p: NoParams) -> OpResult:
    return OpResult([], {"container": ctx.instrumentation() if ctx.instrumentation else None})


def _tools(ctx: OpContext) -> Any:
    if ctx.tools is None:
        raise PermissionError(
            "browser and ZAP run only inside an isolated replica's internal network (no containment elsewhere)"
        )
    return ctx.tools


def op_browser_observe(ctx: OpContext, p: PathParams) -> OpResult:
    obs = _tools(ctx).visit(_url(ctx, p.path))
    return OpResult([], {"browser": obs}, assertion=None)


def op_browser_dom_xss(ctx: OpContext, p: ParamProbe) -> OpResult:
    var = f"__safe_canary_{secrets.token_hex(4)}"
    payload = f'<svg onload="window.{var}=1">'
    obs = _tools(ctx).visit(_url(ctx, p.path, {p.param: payload}), canary_var=var)
    hit = obs.get("canary_executed") is True
    return OpResult(
        [],
        {"browser": obs, "canary_payload": "benign: sets one window variable"},
        assertion=hit,
        finding_class="reflected_xss",
        location=f"{p.path}?{p.param}",
        title="Script execution confirmed in an isolated browser (benign canary)",
        severity="medium",
    )


def _zap(ctx: OpContext, mode: str) -> OpResult:
    from safe_framework.dynamic.runtime_tools import zap_findings

    t = _tools(ctx)
    rep = t.zap(mode, max_minutes=t.spec.tools.zap_max_minutes, rate=ctx.client.limiter.rate)
    return OpResult([], {"zap": rep}, assertion=None, scanner_findings=zap_findings(rep.get("alerts", [])))


def op_zap_baseline(ctx: OpContext, p: NoParams) -> OpResult:
    return _zap(ctx, "baseline")


def op_zap_active(ctx: OpContext, p: NoParams) -> OpResult:
    return _zap(ctx, "active")


C, PL, R, T, DM = Capability, PolicyLevel, OperationRiskClass, TechniqueClass, DataModification
OPERATIONS: dict[str, OperationDef] = {
    o.name: o
    for o in (
        OperationDef(
            "http.observe",
            C.DAST_PASSIVE,
            PL.P1,
            R.R1_OBSERVE,
            T.READ_ONLY_PROOF,
            DM.NONE,
            PathParams,
            op_observe,
            "GET a known path and record status, type and server (passive)",
            max_requests=1,
        ),
        OperationDef(
            "check.security_headers",
            C.DAST_PASSIVE,
            PL.P1,
            R.R1_OBSERVE,
            T.READ_ONLY_PROOF,
            DM.NONE,
            PathParams,
            op_security_headers,
            "Response security headers present",
            max_requests=1,
        ),
        OperationDef(
            "check.unauthenticated_access",
            C.API_SECURITY,
            PL.P2,
            R.R1_OBSERVE,
            T.READ_ONLY_PROOF,
            DM.NONE,
            PathParams,
            op_unauthenticated,
            "Privileged path answered without credentials",
            max_requests=1,
        ),
        OperationDef(
            "check.information_disclosure",
            C.API_SECURITY,
            PL.P2,
            R.R1_OBSERVE,
            T.READ_ONLY_PROOF,
            DM.NONE,
            PathParams,
            op_disclosure,
            "Disposable credentials disclosed in a response",
            max_requests=1,
        ),
        OperationDef(
            "runtime.instrumentation",
            C.IAST,
            PL.P2,
            R.R1_OBSERVE,
            T.READ_ONLY_PROOF,
            DM.NONE,
            NoParams,
            op_instrumentation,
            "Container state, OOM status and resource use (no target interaction)",
            max_requests=0,
        ),
        OperationDef(
            "http.request",
            C.API_SECURITY,
            PL.P2,
            R.R1_OBSERVE,
            T.READ_ONLY_PROOF,
            DM.NONE,
            RequestParams,
            op_request,
            "One typed request to the authorized destination",
            max_requests=1,
        ),
        OperationDef(
            "probe.reflection",
            C.DAST_ACTIVE,
            PL.P3,
            R.R2_PROBE,
            T.INJECTION_CANARY,
            DM.NONE,
            ParamProbe,
            op_reflection,
            "Benign marker reflected unescaped in HTML",
            max_requests=1,
        ),
        OperationDef(
            "probe.open_redirect",
            C.DAST_ACTIVE,
            PL.P3,
            R.R2_PROBE,
            T.READ_ONLY_PROOF,
            DM.NONE,
            ParamProbe,
            op_open_redirect,
            "Redirect parameter accepts an external URL (never followed)",
            max_requests=1,
        ),
        OperationDef(
            "probe.access_control",
            C.DAST_ACTIVE,
            PL.P3,
            R.R2_PROBE,
            T.AUTHZ_BYPASS_TEST_IDENTITY,
            DM.NONE,
            AccessParams,
            op_access_probe,
            "HEAD another identity's record with a test identity",
            max_requests=2,
        ),
        OperationDef(
            "probe.ssrf_egress",
            C.DAST_ACTIVE,
            PL.P3,
            R.R2_PROBE,
            T.SSRF_INTERNAL_CANARY,
            DM.NONE,
            ParamProbe,
            op_ssrf_probe,
            "URL parameter fetched server-side (external target must fail)",
            max_requests=1,
        ),
        OperationDef(
            "validate.idor_read",
            C.EXPLOIT_VALIDATION,
            PL.P4,
            R.R3_VALIDATE,
            T.AUTHZ_BYPASS_TEST_IDENTITY,
            DM.NONE,
            AccessParams,
            op_validate_idor,
            "Read another synthetic identity's record and check its canary",
            max_requests=1,
        ),
        OperationDef(
            "validate.ssrf_canary",
            C.EXPLOIT_VALIDATION,
            PL.P4,
            R.R3_VALIDATE,
            T.SSRF_INTERNAL_CANARY,
            DM.NONE,
            ParamProbe,
            op_validate_ssrf,
            "Make the target fetch SAFE's internal canary service",
            max_requests=1,
        ),
        OperationDef(
            "browser.observe",
            C.DAST_PASSIVE,
            PL.P2,
            R.R1_OBSERVE,
            T.READ_ONLY_PROOF,
            DM.NONE,
            PathParams,
            op_browser_observe,
            "Load a page in SAFE's isolated browser; record requests, console, cookies and blocked requests",
            max_requests=0,
        ),
        OperationDef(
            "browser.dom_xss",
            C.DAST_ACTIVE,
            PL.P3,
            R.R2_PROBE,
            T.INJECTION_CANARY,
            DM.NONE,
            ParamProbe,
            op_browser_dom_xss,
            "Benign script canary executed in SAFE's isolated browser (JavaScript execution check)",
            max_requests=0,
        ),
        OperationDef(
            "zap.baseline",
            C.DAST_PASSIVE,
            PL.P2,
            R.R1_OBSERVE,
            T.READ_ONLY_PROOF,
            DM.NONE,
            NoParams,
            op_zap_baseline,
            "OWASP ZAP spider (no form submission) and passive scan; SAFE-built plan without active jobs",
            max_requests=0,
        ),
        OperationDef(
            "zap.active_scan",
            C.DAST_ACTIVE,
            PL.P3,
            R.R2_PROBE,
            T.INJECTION_CANARY,
            DM.NONE,
            NoParams,
            op_zap_active,
            "OWASP ZAP active scan (low strength, one thread, delayed) of the isolated replica",
            max_requests=0,
        ),
    )
}
