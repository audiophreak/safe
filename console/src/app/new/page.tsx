"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { api, ApiError, useApi } from "@/lib/api";
import { announce } from "@/lib/announce";
import { cleanText } from "@/lib/format";
import { Badge, Button, Card, Empty, Field, Input, Kv, Mono, Notice, Select, Table } from "@/components/ui/core";
import { PageTitle } from "@/components/common";

type Target = {
  id: string;
  name: string;
  kind: string;
  path: string;
  ai_allowed: boolean;
  identity_sha256: string | null;
};
type Plan = {
  target: string;
  target_kind: string;
  depth: string;
  policy: string;
  capabilities: { capability: string; runs: boolean; coverage: string; reasons: string[]; milestone: string | null }[];
  not_selected: string[];
  phases: { phase: string; availability: string; reason: string | null; scanners: string[] }[];
  architecture: Architecture;
  profiles: { profile_id: string; version: string; title: string; description: string; catalogs: string[] }[];
};
type Architecture = {
  available: boolean;
  reason?: string;
  source?: string;
  files?: number;
  truncated?: boolean;
  languages?: { language: string; files: number }[];
  ecosystems?: string[];
  components?: { component: string; count: number; examples: string[] }[];
  suggested_profiles?: { profile: string; why: string }[];
  note?: string;
};
type Standards = {
  imported: { catalog_id: string; version: string; status: string; kind: string; synthetic: number | boolean }[];
};
type Providers = {
  providers: {
    provider: string;
    available: boolean;
    enabled: boolean;
    billing_class: string;
    reason: string;
    simulated: boolean;
  }[];
  routes: Record<string, { provider: string; model: string; effort: string }>;
  budget: { metered_authorization_usd: string };
};
type Settings = {
  concurrency: Record<string, unknown>;
  supervision: Record<string, unknown>;
  targets: Record<string, unknown>;
};

const RUNTIME_KINDS = [
  { id: "source", label: "Source only (static analysis)", available: true, why: "Runs in this wizard." },
  {
    id: "replica",
    label: "Isolated replica (container_i2)",
    available: true,
    why: "Started from the completed static assessment with an owner runtime specification and authorization manifest.",
  },
  {
    id: "staging",
    label: "Staging (manifest destination)",
    available: true,
    why: "Started from the completed static assessment with a manifest naming the exact destination.",
  },
  {
    id: "production",
    label: "Authorized production (P1/P2 only)",
    available: true,
    why: "Needs a production authorization in the manifest; only listed non-invasive checks run.",
  },
  {
    id: "native",
    label: "Native macOS runtime (I3 VM)",
    available: false,
    why: "Unavailable: no disposable macOS VM is provisioned (owner authorization required).",
  },
];

const STATIC_DISCIPLINES = [
  { id: "secrets", label: "Secrets" },
  { id: "sca", label: "Dependencies (SCA + SBOM)" },
  { id: "sast", label: "SAST" },
  { id: "iac_config", label: "Configuration" },
];
const TARGET_ROLES = ["component", "dependency", "artifact", "container_image", "documentation", "related"];

export default function NewAssessment() {
  const router = useRouter();
  const targets = useApi<{ targets: Target[] }>("/api/v1/targets");
  const providers = useApi<Providers>("/api/v1/ai/providers");
  const settings = useApi<Settings>("/api/v1/settings");
  const standards = useApi<Standards>("/api/v1/standards");
  const [target, setTarget] = useState("");
  const [mode, setMode] = useState<"static" | "simulated">("static");
  const [depth, setDepth] = useState("standard");
  const [policy, setPolicy] = useState("P1");
  const [caps, setCaps] = useState<string[]>(STATIC_DISCIPLINES.map((d) => d.id));
  const [extras, setExtras] = useState<{ target: string; role: string }[]>([]);
  const [profile, setProfile] = useState("");
  const [catalogs, setCatalogs] = useState<string[]>([]);
  const capsParam = caps.length === STATIC_DISCIPLINES.length ? "" : caps.join(",");
  const key = target ? `${target}|${depth}|${policy}|${capsParam}|${profile}|${[...catalogs].sort().join(",")}` : "";
  const [planState, setPlanState] = useState<{ key: string; plan: Plan | null; err: string | null }>({
    key: "",
    plan: null,
    err: null,
  });
  const [reviewedKey, setReviewedKey] = useState("");
  const plan = planState.key === key ? planState.plan : null;
  const planErr = planState.key === key ? planState.err : null;
  const reviewed = reviewedKey === key && key !== "";
  const setReviewed = (v: boolean) => setReviewedKey(v ? key : "");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);

  useEffect(() => {
    if (!target) return;
    const k = `${target}|${depth}|${policy}|${capsParam}|${profile}|${[...catalogs].sort().join(",")}`;
    const qs = new URLSearchParams({ target, depth, policy });
    if (capsParam) qs.set("capabilities", capsParam);
    api<Plan>(`/api/v1/plan?${qs.toString()}`)
      .then((p) => {
        setPlanState({ key: k, plan: p, err: null });
        const runs = p.capabilities.filter((c) => c.runs).length;
        announce(`Plan ready for ${p.target}: ${runs} of ${p.capabilities.length} disciplines run`);
      })
      .catch((e: unknown) =>
        setPlanState({
          key: k,
          plan: null,
          err: e instanceof ApiError ? `${e.code}: ${e.message}` : "plan unavailable",
        }),
      );
  }, [target, depth, policy, capsParam, profile, catalogs]);

  async function start() {
    setBusy(true);
    setMsg(null);
    try {
      const capabilities = capsParam ? caps : null;
      const baseline = {
        catalogs: catalogs.length ? catalogs : null,
        applicability_profile: profile || null,
      };
      if (extras.length) {
        const g = await api<{ group_id: string; members: { assessment_id: string }[] }>("/api/v1/assessment-groups", {
          method: "POST",
          body: {
            targets: [{ target, role: "primary" }, ...extras],
            depth,
            mode: mode === "static" ? "static" : "simulate",
            capabilities,
            ...baseline,
          },
        });
        router.push(`/assessment?id=${encodeURIComponent(g.members[0]?.assessment_id ?? "")}`);
        return;
      }
      const r = await api<{ assessment_id: string }>("/api/v1/assessments", {
        method: "POST",
        body: {
          target,
          depth,
          static: mode === "static",
          simulate: mode === "simulated",
          capabilities,
          ...baseline,
        },
      });
      router.push(`/assessment?id=${encodeURIComponent(r.assessment_id)}`);
    } catch (e) {
      setMsg(e instanceof ApiError ? `${e.code}: ${e.message}` : "request failed");
      setBusy(false);
    }
  }

  const sel = targets.data?.targets.find((t) => t.id === target || t.name === target);
  return (
    <div className="space-y-4">
      <PageTitle
        title="New assessment"
        subtitle="Choose the authorized target and options, review the actual plan, then start."
      />
      <div className="grid gap-4 xl:grid-cols-2">
        <Card title="1 · Authorized application and snapshot">
          <Field label="Registered target" htmlFor="n-target">
            <Select id="n-target" value={target} onChange={(e) => setTarget(e.target.value)}>
              <option value="">Select…</option>
              {(targets.data?.targets ?? []).map((t) => (
                <option key={t.id} value={t.name}>
                  {t.name} ({t.kind})
                </option>
              ))}
            </Select>
          </Field>
          {sel && (
            <div className="mt-2">
              <Kv k="Kind" v={sel.kind} />
              <Kv k="Location" v={<Mono>{cleanText(sel.path, 300)}</Mono>} />
              <Kv k="Artifact identity" v={<Mono>{(sel.identity_sha256 ?? "not recorded").slice(0, 24)}</Mono>} />
              <Kv
                k="AI disclosure"
                v={
                  sel.ai_allowed ? (
                    <Badge tone="warn">allowed (per-target policy applies)</Badge>
                  ) : (
                    <Badge>not allowed</Badge>
                  )
                }
              />
              <p className="mt-1 text-xs text-muted-foreground">
                SAFE snapshots the committed revision; the snapshot hash is shown on the monitor.
              </p>
            </div>
          )}
          <div className="mt-3 border-t border-border pt-2" data-testid="extra-targets">
            <p className="text-xs font-medium">Additional targets and roles</p>
            <p className="text-xs text-muted-foreground">
              Each additional target gets its own linked assessment in one group (same depth, mode and disciplines); the
              selected target above is the primary one.
            </p>
            {extras.map((x, i) => (
              <div key={i} className="mt-1 flex items-center gap-2">
                <Select
                  aria-label={`Additional target ${i + 1}`}
                  value={x.target}
                  onChange={(e) => setExtras(extras.map((y, j) => (j === i ? { ...y, target: e.target.value } : y)))}
                >
                  <option value="">Select…</option>
                  {(targets.data?.targets ?? [])
                    .filter((t) => t.name !== target)
                    .map((t) => (
                      <option key={t.id} value={t.name}>
                        {t.name}
                      </option>
                    ))}
                </Select>
                <Select
                  aria-label={`Role of additional target ${i + 1}`}
                  value={x.role}
                  onChange={(e) => setExtras(extras.map((y, j) => (j === i ? { ...y, role: e.target.value } : y)))}
                >
                  {TARGET_ROLES.map((r) => (
                    <option key={r} value={r}>
                      {r}
                    </option>
                  ))}
                </Select>
                <Button variant="ghost" onClick={() => setExtras(extras.filter((_, j) => j !== i))}>
                  Remove
                </Button>
              </div>
            ))}
            <Button variant="ghost" onClick={() => setExtras([...extras, { target: "", role: "component" }])}>
              Add target
            </Button>
          </div>
          <RegisterTarget onDone={() => void targets.reload()} />
        </Card>
        <Card title="2 · Runtime targets">
          <ul className="space-y-1.5 text-sm">
            {RUNTIME_KINDS.map((k) => (
              <li key={k.id} className="flex items-start gap-2">
                <Badge tone={k.available ? "ok" : "muted"}>{k.available ? "supported" : "unavailable"}</Badge>
                <span>
                  <span className={k.available ? "" : "text-muted-foreground"}>{k.label}</span>
                  <span className="block text-xs text-muted-foreground">{k.why}</span>
                </span>
              </li>
            ))}
          </ul>
        </Card>
        <Card title="3 · Depth, disciplines and policy">
          <div className="grid grid-cols-3 gap-2">
            <Field label="Mode" htmlFor="n-mode">
              <Select id="n-mode" value={mode} onChange={(e) => setMode(e.target.value as "static" | "simulated")}>
                <option value="static">Static (real scanners)</option>
                <option value="simulated">Simulated (engine demo, no security result)</option>
              </Select>
            </Field>
            <Field label="Depth" htmlFor="n-depth">
              <Select id="n-depth" value={depth} onChange={(e) => setDepth(e.target.value)}>
                <option value="quick">quick</option>
                <option value="standard">standard</option>
                <option value="deep">deep</option>
              </Select>
            </Field>
            <Field label="Policy ceiling" htmlFor="n-policy">
              <Select id="n-policy" value={policy} onChange={(e) => setPolicy(e.target.value)}>
                {["P1", "P2", "P3", "P4", "P5"].map((p) => (
                  <option key={p} value={p}>
                    {p}
                  </option>
                ))}
              </Select>
            </Field>
          </div>
          <p className="mt-2 text-xs text-muted-foreground">
            Depth changes how much is analysed, never what is permitted. Runtime policy is bounded again by the
            authorization manifest.
          </p>
          <fieldset className="mt-2" data-testid="disciplines">
            <legend className="text-xs font-medium">Static testing disciplines</legend>
            <div className="mt-1 flex flex-wrap gap-3">
              {STATIC_DISCIPLINES.map((d) => (
                <label key={d.id} className="flex items-center gap-1 text-sm">
                  <input
                    type="checkbox"
                    checked={caps.includes(d.id)}
                    onChange={(e) => setCaps(e.target.checked ? [...caps, d.id] : caps.filter((c) => c !== d.id))}
                  />
                  {d.label}
                </label>
              ))}
            </div>
            <p className="mt-1 text-xs text-muted-foreground">
              Deselected disciplines are excluded and reported NOT TESTED (excluded by the owner). Dynamic disciplines
              are chosen per dynamic session and bounded by the manifest.
            </p>
            {caps.length === 0 && <Notice tone="warn">Select at least one discipline.</Notice>}
          </fieldset>
        </Card>
        <Card title="4 · AI review, disclosure and billing">
          {!providers.data ? (
            <p className="text-sm text-muted-foreground">Loading…</p>
          ) : (
            <>
              <Table>
                <thead>
                  <tr>
                    <th>Provider</th>
                    <th>Status</th>
                    <th>Billing</th>
                  </tr>
                </thead>
                <tbody>
                  {providers.data.providers.map((p) => (
                    <tr key={p.provider}>
                      <td>{p.provider}</td>
                      <td>
                        <Badge tone={p.enabled && p.available ? "ok" : "muted"}>
                          {p.enabled ? (p.available ? "enabled" : "enabled, unavailable") : "disabled"}
                        </Badge>
                        <div className="text-xs text-muted-foreground">{cleanText(p.reason, 160)}</div>
                      </td>
                      <td className="text-xs">{p.billing_class}</td>
                    </tr>
                  ))}
                </tbody>
              </Table>
              <h3 className="mt-3 text-xs font-semibold text-muted-foreground">Configured model routes</h3>
              <ul className="text-xs">
                {Object.entries(providers.data.routes).map(([role, r]) => (
                  <li key={role}>
                    {role}: {r.provider} · {r.model} · reasoning {r.effort}
                  </li>
                ))}
              </ul>
              <Notice tone="muted">
                Real inference is disabled and additional metered spending is USD{" "}
                {providers.data.budget.metered_authorization_usd}. AI review attaches to a completed static assessment
                (`safe ai start`); model and reasoning selection in the console is disabled in M6.
              </Notice>
            </>
          )}
        </Card>
        <Card title="5 · Resource limits and rules of engagement">
          {settings.data ? (
            <>
              <Kv k="Concurrency" v={<Mono>{cleanText(settings.data.concurrency, 300)}</Mono>} />
              <Kv k="Supervision" v={<Mono>{cleanText(settings.data.supervision, 300)}</Mono>} />
            </>
          ) : (
            <p className="text-sm text-muted-foreground">Loading…</p>
          )}
          <ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-muted-foreground">
            <li>
              Only registered, attested targets; snapshots are read-only copies; target agent files and hooks are never
              loaded.
            </li>
            <li>
              Scanners run sandboxed without network access; runtime tests only inside isolated replicas or manifest
              destinations.
            </li>
            <li>Exploit validation (P4) always needs your typed approval; P5 only inside manifest rules.</li>
          </ul>
        </Card>
      </div>
      <Card title="6 · Detected architecture, profile and baselines">
        <ArchitectureReview
          target={target}
          plan={plan}
          standards={standards.data}
          profile={profile}
          setProfile={(id, cats) => {
            setProfile(id);
            if (cats.length) setCatalogs(Array.from(new Set([...catalogs, ...cats])));
          }}
          catalogs={catalogs}
          setCatalogs={setCatalogs}
        />
      </Card>
      <Card title="7 · Actual plan">
        {!target ? (
          <Empty>Select a target to compute the plan.</Empty>
        ) : planErr ? (
          <Notice tone="bad">{planErr}</Notice>
        ) : !plan ? (
          <p className="text-sm text-muted-foreground">Computing…</p>
        ) : (
          <div className="space-y-3">
            <p className="text-sm">
              Target <b>{plan.target}</b> ({plan.target_kind}) · depth {plan.depth} · policy {plan.policy} · mode {mode}
            </p>
            <p className="text-sm" data-testid="plan-baselines">
              Baselines: {catalogs.length ? catalogs.join(", ") : "none (no control coverage matrix)"} · profile:{" "}
              {profile || "none"}
            </p>
            {mode === "simulated" && (
              <Notice tone="warn">
                Simulated mode exercises the engine only; results are labelled SIMULATED and are never security results.
              </Notice>
            )}
            <div className="grid gap-4 lg:grid-cols-2">
              <Table>
                <thead>
                  <tr>
                    <th>Discipline</th>
                    <th>Runs</th>
                    <th>Coverage / reason</th>
                  </tr>
                </thead>
                <tbody>
                  {plan.capabilities.map((c) => (
                    <tr key={c.capability}>
                      <td>{c.capability}</td>
                      <td>
                        <Badge tone={c.runs ? "ok" : "muted"}>{c.runs ? "runs" : "not tested"}</Badge>
                      </td>
                      <td className="text-xs">
                        {c.coverage}
                        {c.reasons.length ? ` — ${c.reasons.join(", ")}` : ""}
                        {c.milestone ? ` (${c.milestone})` : ""}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </Table>
              <Table>
                <thead>
                  <tr>
                    <th>Phase</th>
                    <th>Availability</th>
                    <th>Scanners</th>
                  </tr>
                </thead>
                <tbody>
                  {plan.phases.map((p) => (
                    <tr key={p.phase}>
                      <td>{p.phase}</td>
                      <td>
                        <Badge
                          tone={
                            p.availability === "implemented" ? "ok" : p.availability === "simulated" ? "warn" : "muted"
                          }
                        >
                          {p.availability}
                        </Badge>
                        <div className="text-xs text-muted-foreground">{cleanText(p.reason, 160)}</div>
                      </td>
                      <td className="text-xs">{p.scanners.join(", ") || "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            </div>
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={reviewed} onChange={(e) => setReviewed(e.target.checked)} />I reviewed
              this plan and I am authorized to assess this target.
            </label>
            {msg && <Notice tone="bad">{msg}</Notice>}
            <Button
              disabled={!reviewed || busy || caps.length === 0 || extras.some((x) => !x.target)}
              onClick={() => void start()}
            >
              {busy ? "Starting…" : "Start assessment"}
            </Button>
          </div>
        )}
      </Card>
    </div>
  );
}

function ArchitectureReview({
  target,
  plan,
  standards,
  profile,
  setProfile,
  catalogs,
  setCatalogs,
}: {
  target: string;
  plan: Plan | null;
  standards: Standards | null | undefined;
  profile: string;
  setProfile: (id: string, catalogs: string[]) => void;
  catalogs: string[];
  setCatalogs: (c: string[]) => void;
}) {
  if (!target) return <Empty>Select a target to detect its architecture.</Empty>;
  if (!plan) return <p className="text-sm text-muted-foreground">Detecting…</p>;
  const a = plan.architecture;
  const imported = Array.from(
    new Map(
      (standards?.imported ?? []).filter((c) => !c.synthetic && c.status !== "draft").map((c) => [c.catalog_id, c]),
    ).values(),
  );
  const missing = plan.profiles
    .find((p) => p.profile_id === profile)
    ?.catalogs.filter((c) => !imported.some((i) => i.catalog_id === c));
  return (
    <div className="grid gap-4 lg:grid-cols-2" data-testid="architecture-review">
      <section aria-labelledby="arch-h">
        <h3 id="arch-h" className="text-xs font-semibold text-muted-foreground">
          Detected architecture
        </h3>
        {!a.available ? (
          <Notice tone="warn">{cleanText(a.reason ?? "unavailable", 200)}</Notice>
        ) : (
          <>
            <Kv
              k="Source"
              v={`${cleanText(a.source ?? "", 80)} · ${a.files ?? 0} files${a.truncated ? " (truncated)" : ""}`}
            />
            <Kv
              k="Languages"
              v={(a.languages ?? []).map((l) => `${l.language} (${l.files})`).join(", ") || "none detected"}
            />
            <Kv k="Dependency ecosystems" v={(a.ecosystems ?? []).join(", ") || "none detected"} />
            <ul className="mt-1 list-disc pl-5 text-xs">
              {(a.components ?? []).map((c) => (
                <li key={c.component}>
                  {c.component} ({c.count}) <Mono>{cleanText(c.examples.join(", "), 160)}</Mono>
                </li>
              ))}
              {(a.components ?? []).length === 0 && <li>No container, IaC, macOS or shell components detected.</li>}
            </ul>
            <p className="mt-1 text-xs text-muted-foreground">{cleanText(a.note ?? "", 200)}</p>
          </>
        )}
      </section>
      <section aria-labelledby="prof-h" className="space-y-2">
        <h3 id="prof-h" className="text-xs font-semibold text-muted-foreground">
          Applicability profile and baselines
        </h3>
        <Field label="Applicability profile" htmlFor="n-profile">
          <Select
            id="n-profile"
            value={profile}
            onChange={(e) =>
              setProfile(e.target.value, plan.profiles.find((p) => p.profile_id === e.target.value)?.catalogs ?? [])
            }
          >
            <option value="">None</option>
            {plan.profiles.map((p) => (
              <option key={p.profile_id} value={p.profile_id}>
                {p.profile_id} {p.version}
                {(a.suggested_profiles ?? []).some((s) => s.profile === p.profile_id) ? " (suggested)" : ""}
              </option>
            ))}
          </Select>
        </Field>
        {(a.suggested_profiles ?? []).map((s) => (
          <p key={s.profile} className="text-xs text-muted-foreground">
            Suggested {s.profile}: {cleanText(s.why, 160)}
          </p>
        ))}
        {missing && missing.length > 0 && (
          <Notice tone="warn">
            This profile selects baselines that are not imported: {missing.join(", ")}. Import them with `safe standards
            import` first.
          </Notice>
        )}
        <fieldset data-testid="baselines">
          <legend className="text-xs font-medium">Baselines to pin (current imported versions)</legend>
          {imported.length === 0 ? (
            <p className="text-xs text-muted-foreground">No baselines imported.</p>
          ) : (
            <div className="mt-1 flex flex-col gap-1">
              {imported.map((c) => (
                <label key={c.catalog_id} className="flex items-center gap-2 text-sm">
                  <input
                    type="checkbox"
                    checked={catalogs.includes(c.catalog_id)}
                    onChange={(e) =>
                      setCatalogs(
                        e.target.checked ? [...catalogs, c.catalog_id] : catalogs.filter((x) => x !== c.catalog_id),
                      )
                    }
                  />
                  {c.catalog_id} <span className="text-xs text-muted-foreground">({c.kind})</span>
                </label>
              ))}
            </div>
          )}
        </fieldset>
        <p className="text-xs text-muted-foreground">
          Pinned baselines produce the control coverage matrix; a profile narrows which controls apply. Neither changes
          what SAFE is permitted to test.
        </p>
      </section>
    </div>
  );
}

function RegisterTarget({ onDone }: { onDone: () => void }) {
  const [open, setOpen] = useState(false);
  const [path, setPath] = useState("");
  const [name, setName] = useState("");
  const [attest, setAttest] = useState(false);
  const [msg, setMsg] = useState<{ tone: "ok" | "bad"; text: string } | null>(null);
  async function submit() {
    setMsg(null);
    try {
      await api("/api/v1/targets", { method: "POST", body: { path, name, attest, ai_allowed: false } });
      setMsg({ tone: "ok", text: "Target registered." });
      onDone();
    } catch (e) {
      setMsg({ tone: "bad", text: e instanceof ApiError ? `${e.code}: ${e.message}` : "request failed" });
    }
  }
  if (!open)
    return (
      <Button className="mt-3" variant="outline" size="sm" onClick={() => setOpen(true)}>
        Register a target…
      </Button>
    );
  return (
    <div className="mt-3 space-y-2 rounded-lg border p-3">
      <p className="text-xs text-muted-foreground">
        Only directories below the configured registration roots are accepted (checked by the service).
      </p>
      <Field label="Repository path" htmlFor="t-path">
        <Input
          id="t-path"
          value={path}
          onChange={(e) => setPath(e.target.value)}
          placeholder="~/Projects/example-app"
        />
      </Field>
      <Field label="Name" htmlFor="t-name">
        <Input id="t-name" value={name} onChange={(e) => setName(e.target.value)} />
      </Field>
      <label className="flex items-center gap-2 text-sm">
        <input type="checkbox" checked={attest} onChange={(e) => setAttest(e.target.checked)} /> I own this application
        or am authorized to assess it.
      </label>
      {msg && <Notice tone={msg.tone}>{msg.text}</Notice>}
      <Button size="sm" disabled={!path || !name || !attest} onClick={() => void submit()}>
        Register
      </Button>
    </div>
  );
}
