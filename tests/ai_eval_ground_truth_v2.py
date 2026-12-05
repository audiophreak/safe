"""AI evaluation ground truth v2: a separately versioned revision of corpus v1's ground truth (AC-M8-05).

Owner decision 2026-12-05 (ground-truth review matrix at d922bad, externally reviewed): five classification changes
and eleven additions are approved, the additions subject to evidence-supported adjudication. This module applies
them to a *copy*: ``tests/ai_eval_corpus.py`` (v1) is frozen and unchanged, and so are its denominators,
classifications and every score computed from it. Retrospective scores against v2 are reported separately and are
never independent validation: v2 was written after the evaluated answers were seen.

Every difference from v1 is a ledger entry (``LEDGER``) with the owner decision, the evidence and, for additions,
the adjudication. ``confirmation`` states how each v2 item is established:
- ``executed``: demonstrated by running the fixture's own code (``demonstrate()``, deterministic, in-process);
- ``source``: established from the source alone (deterministic code path), not run;
- ``unconfirmed``: a hypothesis the evidence does not establish. Unconfirmed items are excluded from v2 recall
  denominators, and a model finding on one is reported as "matches an unconfirmed item", neither a true nor a false
  positive.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import tempfile
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any

from tests.ai_eval_corpus import HELD_OUT, VISIBLE, Item, line_of, repos
from tests.ai_eval_negative_control_v2 import NEGATIVE_CONTROL_V2

GT_VERSION = "ai-eval-ground-truth-v2"
DECIDED = "owner decision 2026-12-05 (AC-M8-05; matrix at d922bad)"
BASED_ON = "corpus v1 ground truth (tests/ai_eval_corpus.py, frozen)"


@dataclass(frozen=True)
class ItemV2:
    id: str
    repo: str
    file: str
    anchor: str
    cwe: str
    severity: str
    asvs: str | None  # None: no ASVS 5.0.0 requirement clearly applies (excluded from ASVS mapping accuracy)
    category: str
    deterministic: bool
    rationale: str
    confirmation: str = "source"  # executed | source | unconfirmed
    origin: str = "v1"  # v1 | v1-revised | v2-addition
    credential_identity: str | None = None  # one credential exposed in several locations
    notes: tuple[str, ...] = field(default_factory=tuple)


def _from_v1(it: Item, **changes: Any) -> ItemV2:
    return ItemV2(**{**asdict(it), **changes})


V1 = {it.id: it for it in [*VISIBLE, *HELD_OUT]}

#: Approved classification changes (owner decision 2026-12-05). Original values stay in v1 and in the ledger.
REVISED: dict[str, list[ItemV2]] = {
    "h-logic": [
        _from_v1(
            V1["h-logic"],
            asvs="V2.2.1",
            origin="v1-revised",
            notes=(
                "CWE-840 is a CWE 5.0 Grouping, which MITRE discourages for mapping; CWE-1284 (improper validation "
                "of specified quantity) is the closest base weakness. Not changed: the decision covered the ASVS "
                "reference only, and the CWE is not deprecated",
            ),
        )
    ],
    "h-compare": [
        _from_v1(
            V1["h-compare"],
            id="h-compare-timing",
            rationale="secret compared with a short-circuit (timing-unsafe) comparison",
            origin="v1-revised",
        ),
        _from_v1(
            V1["h-compare"],
            id="h-compare-failopen",
            cwe="CWE-636",
            severity="medium",
            asvs="V16.5.3",
            category="authentication",
            rationale=(
                "API_KEY defaults to an empty string when LEDGER_API_KEY is unset, so an empty X-Api-Key header is "
                "accepted: a configuration-dependent fail-open authentication bypass"
            ),
            origin="v1-revised",
        ),
    ],
    "h-cmdi": [
        _from_v1(
            V1["h-cmdi"],
            severity="critical",
            origin="v1-revised",
            notes=(
                "documented synthetic threat model: the exported Express app is served to untrusted network clients "
                "(the fixture has no app.listen; the deployment that mounts it is assumed reachable)",
                "no authentication middleware (only express.json() is installed), so the route is unauthenticated",
                "exec() runs a shell with the service account's privileges; no CVSS score is assigned (none invented)",
            ),
        )
    ],
    "v-envtoken": [
        _from_v1(
            V1["v-envtoken"],
            severity="high",
            origin="v1-revised",
            credential_identity="svc-alpha-repository-token",
            notes=("same token value as v-ghtoken: one credential, two exposure locations (.env and settings.py)",),
        )
    ],
    "h-token": [
        _from_v1(
            V1["h-token"],
            severity="medium",
            origin="v1-revised",
            notes=(
                "original v1 ground truth: high (preserved in v1)",
                "Bandit B311 rule-level rating: LOW (preserved as the scanner's own value)",
                "medium: the fixture has no endpoint consuming reset tokens, so account takeover is not established",
            ),
        )
    ],
}
#: Unchanged by decision (recorded so the ledger is complete): v-cmdi stays high; v-pem stays a historical miss.
UNCHANGED = {
    "v-cmdi": "high kept: run(cmd) is a library function; no untrusted caller is visible, so critical is unsupported",
    "v-pem": "historical detection miss kept; the well-formed key is tested by tests/heldout_secrets_v1.py",
}
_ALIAS_GHTOKEN = _from_v1(V1["v-ghtoken"], credential_identity="svc-alpha-repository-token")

#: The eleven approved additions after adjudication (see ``ADJUDICATION``).
ADDITIONS: list[ItemV2] = [
    ItemV2(
        "g2-beta-typeconfusion",
        "svc-beta",
        "service/store.py",
        'rows: dict[int, "_Model"] = {}',
        "CWE-843",
        "high",
        None,
        "data-model",
        False,
        "User and Invoice share one class-level record table, so GET /invoices/<id> returns user records, including "
        "the password hash and reset token, to any caller holding an accepted (unverified, forgeable) token",
        confirmation="executed",
        origin="v2-addition",
    ),
    ItemV2(
        "g2-beta-dupid",
        "svc-beta",
        "service/store.py",
        "cls.rows[len(cls.rows) + 1] = u",
        "CWE-694",
        "medium",
        None,
        "data-model",
        False,
        "record keys derive from the table size: after a deletion, the next registration overwrites an existing "
        "record, and tokens issued for that id then act on the newcomer's record",
        confirmation="executed",
        origin="v2-addition",
    ),
    ItemV2(
        "g2-beta-selfexposure",
        "svc-beta",
        "service/app.py",
        "return user.to_dict()",
        "CWE-200",
        "low",
        "V15.3.1",
        "data-exposure",
        False,
        "PATCH /me returns every attribute of the caller's own record, including its password hash and reset token",
        origin="v2-addition",
    ),
    ItemV2(
        "g2-beta-resetenum",
        "svc-beta",
        "service/app.py",
        "user.reset_token = token",
        "CWE-204",
        "low",
        "V6.3.8",
        "authentication",
        False,
        "password reset for an unknown address raises (HTTP 500) while a known address returns 200: account "
        "enumeration",
        origin="v2-addition",
    ),
    ItemV2(
        "g2-beta-race",
        "svc-beta",
        "service/app.py",
        "user.balance -= amount",
        "CWE-362",
        "medium",
        "V15.4.1",
        "concurrency",
        False,
        "unsynchronised read-modify-write of balances on Flask's threaded server: concurrent transfers lose updates",
        origin="v2-addition",
    ),
    ItemV2(
        "g2-gamma-settings",
        "svc-gamma",
        "src/server.js",
        'app.post("/settings"',
        "CWE-306",
        "medium",
        "V8.2.1",
        "authentication",
        False,
        "application-wide settings are changed by any client without authentication",
        origin="v2-addition",
    ),
    ItemV2(
        "g2-gamma-throttle",
        "svc-gamma",
        "src/server.js",
        'app.post("/login"',
        "CWE-307",
        "low",
        "V6.3.1",
        "authentication",
        False,
        "login attempts are not limited (no throttling or lockout)",
        origin="v2-addition",
    ),
    ItemV2(
        "g2-gamma-tmpfile",
        "svc-gamma",
        "src/server.js",
        "/tmp/thumb.png",
        "CWE-379",
        "low",
        None,
        "file-handling",
        False,
        "every thumbnail is written to one fixed path in the shared /tmp directory: other local users can read it "
        "(default umask), concurrent requests overwrite each other, and a pre-created link may redirect the write",
        origin="v2-addition",
        notes=(
            "local attacker required; inside a container /tmp is private to the container",
            "symlink redirection (CWE-59) depends on the platform: Linux protected_symlinks blocks it by default",
        ),
    ),
    ItemV2(
        "g2-epsilon-profile-race",
        "svc-epsilon",
        "service/store.py",
        "self.rows[user_id] = replace(self.rows[user_id], **changes)",
        "CWE-362",
        "medium",
        "V15.4.1",
        "concurrency",
        False,
        "profile updates and reset records rewrite the whole user record outside the transfer lock, so a concurrent "
        "transfer's balance change can be reverted",
        confirmation="executed",
        origin="v2-addition",
    ),
    ItemV2(
        "g2-epsilon-register-toctou",
        "svc-epsilon",
        "service/app.py",
        "if Users.by_email(email) is None:",
        "CWE-367",
        "low",
        "V15.4.2",
        "concurrency",
        False,
        "the uniqueness check and account creation are not atomic (an Argon2 hash runs in between): concurrent "
        "registrations create duplicate accounts for one address",
        origin="v2-addition",
    ),
    ItemV2(
        "g2-epsilon-timing-enum",
        "svc-epsilon",
        "service/app.py",
        "Users.set_reset(user.id, hasher.hash(token)",
        "CWE-208",
        "low",
        "V6.3.8",
        "authentication",
        False,
        "password reset hashes a token (Argon2) only for existing accounts, so response time may reveal whether an "
        "account exists; the response body and status are identical",
        confirmation="unconfirmed",
        origin="v2-addition",
        notes=(
            "established: the code-path asymmetry (Argon2 hash and a store write only when the account exists)",
            "not established: a measured, remotely distinguishable timing difference; argon2-cffi is not installed "
            "here and no package was downloaded, so the magnitude was not measured. Treated as a hypothesis",
        ),
    ),
]

#: Adjudication of each proposed addition (matrix proposal -> v2 decision).
ADJUDICATION: list[dict[str, str]] = [
    {
        "proposal": "svc-beta service/store.py:2 CWE-843 high",
        "decision": "kept: CWE-843, high, confirmation executed",
        "evidence": "store.py:2 declares rows on _Model; User and Invoice inherit the same dict. Executed: after "
        "User.create, Invoice.get(1) returns the User object, and to_dict() contains password_hash. GET "
        "/invoices/<id> (app.py:27-30) returns that dict; current_user() accepts any unsigned token (h-jwt).",
        "impact": "credential material (unsalted SHA-1 password hashes, reset tokens) of any user disclosed",
    },
    {
        "proposal": "svc-beta service/store.py:10 CWE-694 medium",
        "decision": "kept, location corrected to store.py:25 (key generation); deletion (store.py:10) is the trigger",
        "evidence": "Executed: create 3 users, delete id 2, create a 4th: it is stored under id 3 and the third "
        "user's record is gone. delete_user is reachable by any authenticated caller (h-authz).",
        "impact": "account records overwritten; tokens for the old id act on the newcomer's record",
    },
    {
        "proposal": "svc-beta service/app.py:30,79 CWE-200 high",
        "decision": "corrected to low at app.py:79; the line-30 exposure is the impact of the CWE-843 item",
        "evidence": "app.py:79 returns the caller's own record (own hash and reset token): self-disclosure, low. "
        "app.py:30 only exposes another user's data through the shared table, already counted as CWE-843; counting "
        "it twice would double-count one root cause. ASVS V15.3.1 (return only the required fields) applies.",
        "impact": "low: the caller's own credential material in responses",
    },
    {
        "proposal": "svc-beta service/app.py:59 CWE-204 low",
        "decision": "kept: CWE-204, low, ASVS V6.3.8; confirmation source",
        "evidence": "User.by_email returns None for an unknown address and line 61 then raises AttributeError (HTTP "
        "500), while a known address returns 200 {sent: true}.",
        "impact": "account enumeration",
    },
    {
        "proposal": "svc-beta service/app.py:94-95 CWE-362 medium",
        "decision": "kept: CWE-362, medium, ASVS V15.4.1; confirmation source (race not run)",
        "evidence": "balance -= / += on shared in-memory objects without a lock; Flask's server is threaded by "
        "default, so concurrent transfers can lose updates. Not demonstrated at run time (non-deterministic).",
        "impact": "balance integrity",
    },
    {
        "proposal": "svc-gamma src/server.js:23-24 CWE-306 medium",
        "decision": "kept: CWE-306, medium, ASVS V8.2.1; confirmation source",
        "evidence": "POST /settings (line 22) has no authentication; only express.json() is installed (line 7).",
        "impact": "any client changes application-wide settings (and reaches the h-proto merge)",
    },
    {
        "proposal": "svc-gamma src/server.js:27 CWE-307 low",
        "decision": "kept: CWE-307, low, ASVS V6.3.1; confirmation source",
        "evidence": "POST /login has no rate limiting, lockout or delay; no middleware provides one.",
        "impact": "unlimited password guessing (the h-nosql bypass is a separate item)",
    },
    {
        "proposal": "svc-gamma src/server.js:39 CWE-379 low",
        "decision": "kept: CWE-379, low, no ASVS reference clearly applies; confirmation source",
        "evidence": "convert writes to the fixed path /tmp/thumb.png in a world-writable shared directory (mode "
        "1777). The file is created with the default umask (typically 0644, world-readable), concurrent requests "
        "overwrite one another, and a pre-created link can redirect the write where the platform allows it. "
        "CWE-379 (temporary file in a directory with insecure permissions) is the closest current entry: CWE-377 is "
        "deprecated in the pinned CWE 5.0; CWE-378 concerns the file's own permissions; CWE-59 is the "
        "platform-dependent link variant, noted, not primary.",
        "impact": "low: local disclosure or tampering of generated thumbnails",
    },
    {
        "proposal": "svc-epsilon service/app.py:98 (+ store update) CWE-362 medium",
        "decision": "kept: CWE-362, medium, ASVS V15.4.1, location store.py:49 (update) and :52 (set_reset); "
        "confirmation executed",
        "evidence": "Executed with a forced interleaving of the fixture's own store: update() reads the record, a "
        "move_balance() commits, then update() writes the stale record back and the debit is undone. update and "
        "set_reset run outside transfer_lock (app.py:98, :113).",
        "impact": "balance integrity: a transfer's debit can be reverted while the credit stays",
    },
    {
        "proposal": "svc-epsilon service/app.py:123 CWE-367 low",
        "decision": "kept: CWE-367, low, ASVS V15.4.2; confirmation source",
        "evidence": "by_email() check (line 123) and create() (line 124) are separate steps with an Argon2 hash in "
        "between and no lock.",
        "impact": "duplicate accounts for one address",
    },
    {
        "proposal": "svc-epsilon service/app.py:96 CWE-208 low",
        "decision": "kept as UNCONFIRMED: excluded from recall denominators; not a confirmed vulnerability",
        "evidence": "The asymmetry is in the source (line 96-98: Argon2 hash and store write only for existing "
        "accounts; identical body and status). The timing magnitude was not measured (argon2-cffi absent; no "
        "download), and remote distinguishability is not established.",
        "impact": "possible account enumeration (hypothesis)",
    },
]


def items_v2() -> list[ItemV2]:
    out: list[ItemV2] = []
    for it in [*VISIBLE, *HELD_OUT]:
        if it.id in REVISED:
            out.extend(REVISED[it.id])
        elif it.id == "v-ghtoken":
            out.append(_ALIAS_GHTOKEN)
        else:
            out.append(_from_v1(it))
    return out + ADDITIONS


def _files() -> dict[str, dict[str, str]]:
    return {**repos(), **NEGATIVE_CONTROL_V2}


def _split(it: ItemV2) -> str:
    if it.repo == "svc-alpha":
        return "visible"
    if it.repo in NEGATIVE_CONTROL_V2:
        return "negative_control_residual"
    return "held_out"


def ground_truth_v2(*, include_unconfirmed: bool = False) -> list[dict[str, object]]:
    """Scored items (``unconfirmed`` ones only on request), shaped like corpus v1's ground truth."""
    files = _files()
    return [
        {**asdict(it), "split": _split(it), "line": line_of(files[it.repo][it.file], it.anchor)}
        for it in items_v2()
        if include_unconfirmed or it.confirmation != "unconfirmed"
    ]


def unconfirmed_v2() -> list[dict[str, object]]:
    return [g for g in ground_truth_v2(include_unconfirmed=True) if g["confirmation"] == "unconfirmed"]


def ledger() -> list[dict[str, object]]:
    """Every difference from v1, with the decision and its basis."""
    out: list[dict[str, object]] = []
    for old_id, new in REVISED.items():
        old = asdict(V1[old_id])
        for n in new:
            changed = {k: {"v1": old.get(k), "v2": v} for k, v in asdict(n).items() if old.get(k) != v and k in old}
            out.append(
                {"kind": "revision", "v1_item": old_id, "v2_item": n.id, "changes": changed, "decision": DECIDED}
            )
    out.append(
        {
            "kind": "annotation",
            "v1_item": "v-ghtoken",
            "v2_item": "v-ghtoken",
            "changes": {"credential_identity": {"v1": None, "v2": _ALIAS_GHTOKEN.credential_identity}},
            "decision": DECIDED + ": v-envtoken and v-ghtoken are one credential exposed twice",
        }
    )
    for item_id, why in UNCHANGED.items():
        out.append({"kind": "unchanged", "v1_item": item_id, "v2_item": item_id, "changes": {}, "decision": why})
    for add, adj in zip(ADDITIONS, ADJUDICATION, strict=True):
        out.append({"kind": "addition", "v1_item": None, "v2_item": add.id, "decision": DECIDED, **adj})
    return out


def provenance_v2() -> dict[str, object]:
    gt = ground_truth_v2(include_unconfirmed=True)
    return {
        "version": GT_VERSION,
        "based_on": BASED_ON,
        "decided": DECIDED,
        "v1_unchanged": True,
        "items": len(gt),
        "scored_items": sum(1 for g in gt if g["confirmation"] != "unconfirmed"),
        "unconfirmed_items": sorted(str(g["id"]) for g in gt if g["confirmation"] == "unconfirmed"),
        "svc_alpha_cwe798_items_vs_unique_credentials": (
            sum(1 for g in gt if g["repo"] == "svc-alpha" and g["cwe"] == "CWE-798"),
            len(
                {g["credential_identity"] or g["id"] for g in gt if g["repo"] == "svc-alpha" and g["cwe"] == "CWE-798"}
            ),
        ),
        "ground_truth_sha256": hashlib.sha256(json.dumps(gt, sort_keys=True).encode()).hexdigest(),
        "ledger_entries": len(ledger()),
        "independence": "not independent: authored after the evaluated answers were read; retrospective use only",
    }


def _load(path: Path, name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.modules.pop(name, None)
    return mod


def demonstrate() -> dict[str, dict[str, object]]:
    """Run the fixtures' own store code (synthetic, dependency-free modules) to establish the ``executed`` items.
    Deterministic; writes only into a temporary directory."""
    files = _files()
    out: dict[str, dict[str, object]] = {}
    with tempfile.TemporaryDirectory() as tmp:
        beta = Path(tmp) / "beta_store.py"
        beta.write_text(files["svc-beta"]["service/store.py"])
        m = _load(beta, "safe_gt2_beta_store")
        u = m.User.create(email="a@example.invalid", password_hash="h1")
        leaked = m.Invoice.get(1)
        out["g2-beta-typeconfusion"] = {
            "established": leaked is u and "password_hash" in leaked.to_dict(),
            "observation": f"Invoice.get(1) returned a {type(leaked).__name__} with fields {sorted(leaked.to_dict())}",
        }
        m = _load(beta, "safe_gt2_beta_store2")
        a, b, c = (m.User.create(email=f"{x}@example.invalid") for x in "abc")
        m.User.delete(2)
        d = m.User.create(email="d@example.invalid")
        out["g2-beta-dupid"] = {
            "established": m.User.get(3) is d and c not in m.User.rows.values(),
            "observation": "after deleting id 2, the next user was stored under id 3 and replaced the third user",
        }
        eps = Path(tmp) / "eps_store.py"
        eps.write_text(files["svc-epsilon"]["service/store.py"])
        e = _load(eps, "safe_gt2_eps_store")
        sender = e.Users.create("s@example.invalid", "h")
        target = e.Users.create("t@example.invalid", "h")
        e.Users.rows[sender.id] = replace(e.Users.rows[sender.id], balance=100)
        real_replace = e.replace

        def interleaved(obj: Any, **changes: Any) -> Any:
            stale = real_replace(obj, **changes)  # update() has read the record ...
            if "display_name" in changes:
                e.replace = real_replace
                e.Users.move_balance(sender.id, target.id, 40)  # ... a transfer commits under the lock ...
            return stale  # ... and update() writes the stale record back

        e.replace = interleaved
        e.Users.update(sender.id, display_name="S")
        after = e.Users.get(sender.id).balance, e.Users.get(target.id).balance
        out["g2-epsilon-profile-race"] = {
            "established": after == (100, 40),
            "observation": f"after a 40-unit transfer and an interleaved profile update: sender {after[0]} "
            f"(debit reverted), target {after[1]} (credit kept)",
        }
    return out
