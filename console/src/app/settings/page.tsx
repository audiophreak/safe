"use client";

import { useState } from "react";
import { api, ApiError, useApi } from "@/lib/api";
import { bytes, cleanText } from "@/lib/format";
import { Badge, Button, Card, Field, Input, Kv, Mono, Notice, Select, Table } from "@/components/ui/core";
import { PageTitle } from "@/components/common";

type Settings = {
  read_only: boolean;
  governance: { owner_identity: string | null; release_policy_file: string | null };
  how_to_change: string;
  service: Record<string, unknown>;
  storage: Record<string, unknown>;
  concurrency: Record<string, unknown>;
  supervision: Record<string, unknown>;
  targets: Record<string, unknown>;
  runtime: Record<string, unknown>;
  ai: {
    enabled_providers: string[];
    routes: Record<string, { provider: string; model: string; effort: string }>;
    budget: Record<string, unknown>;
  };
  browser_storage: string;
};
type Tools = {
  tools: {
    tool_id?: string;
    id?: string;
    version?: string;
    available?: boolean;
    installed?: boolean;
    licence?: string;
    title?: string;
  }[];
};
type Dash = { storage: { free_bytes: number | null; total_bytes: number | null } };

function Section({ title, data }: { title: string; data: Record<string, unknown> }) {
  return (
    <Card title={title}>
      {Object.entries(data).map(([k, v]) => (
        <Kv key={k} k={k} v={<Mono>{cleanText(v, 300)}</Mono>} />
      ))}
    </Card>
  );
}

const ROLES = ["standard_review", "deep_review", "complex_reasoning", "challenge"] as const;
const PROVIDERS = ["fake", "manual", "claude_code", "anthropic_api"];
const EFFORTS = ["low", "medium", "high", "xhigh", "max"];
type Route = { provider: string; model: string; effort: string };

function EditableSettings({ s, onSaved }: { s: Settings; onSaved: () => void }) {
  const [routes, setRoutes] = useState<Record<string, Route>>(() => ({ ...s.ai.routes }));
  const [conc, setConc] = useState(String(s.concurrency.max_concurrent_assessments ?? 2));
  const [deep, setDeep] = useState(String(s.concurrency.max_deep_assessments ?? 1));
  const [keepAwake, setKeepAwake] = useState(Boolean(s.runtime.keep_awake));
  const [owner, setOwner] = useState(s.governance?.owner_identity ?? "");
  const [msg, setMsg] = useState<{ tone: "ok" | "bad"; text: string } | null>(null);
  async function save() {
    setMsg(null);
    try {
      const body: Record<string, unknown> = {
        ai_routes: routes,
        max_concurrent_assessments: Number(conc),
        max_deep_assessments: Number(deep),
        keep_awake: keepAwake,
      };
      if (owner.trim()) body.owner_identity = owner.trim();
      const r = await api<{ routes_with_disabled_provider: Record<string, string>; note: string }>("/api/v1/settings", {
        method: "PUT",
        body,
      });
      const disabled = Object.keys(r.routes_with_disabled_provider);
      setMsg({
        tone: "ok",
        text: `Saved.${disabled.length ? ` Routes with a disabled provider (${disabled.join(", ")}): ${r.note}` : ""}`,
      });
      onSaved();
    } catch (e) {
      setMsg({ tone: "bad", text: e instanceof ApiError ? `${e.code}: ${e.message}` : "request failed" });
    }
  }
  return (
    <Card title="Editable settings (validated by the backend)">
      <p className="mb-2 text-xs text-muted-foreground">
        Model and reasoning preferences per role. Choosing a provider never enables it: real inference stays disabled
        until the owner enables a provider with a recorded authorization in the configuration file. Metered spending
        stays USD 0.
      </p>
      <Table>
        <thead>
          <tr>
            <th>Role</th>
            <th>Provider</th>
            <th>Model</th>
            <th>Reasoning effort</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          {ROLES.map((role) => {
            const r = routes[role] ?? { provider: "manual", model: "", effort: "high" };
            const enabled = s.ai.enabled_providers.includes(r.provider);
            return (
              <tr key={role}>
                <td>{role}</td>
                <td>
                  <Select
                    aria-label={`Provider for ${role}`}
                    value={r.provider}
                    onChange={(e) => setRoutes({ ...routes, [role]: { ...r, provider: e.target.value } })}
                  >
                    {PROVIDERS.map((p) => (
                      <option key={p} value={p}>
                        {p}
                      </option>
                    ))}
                  </Select>
                </td>
                <td>
                  <Input
                    aria-label={`Model for ${role}`}
                    value={r.model}
                    onChange={(e) => setRoutes({ ...routes, [role]: { ...r, model: e.target.value } })}
                  />
                </td>
                <td>
                  <Select
                    aria-label={`Effort for ${role}`}
                    value={r.effort}
                    onChange={(e) => setRoutes({ ...routes, [role]: { ...r, effort: e.target.value } })}
                  >
                    {EFFORTS.map((x) => (
                      <option key={x} value={x}>
                        {x}
                      </option>
                    ))}
                  </Select>
                </td>
                <td>
                  <Badge tone={enabled ? "ok" : "muted"}>{enabled ? "provider enabled" : "provider disabled"}</Badge>
                </td>
              </tr>
            );
          })}
        </tbody>
      </Table>
      <div className="mt-3 grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Field label="Max concurrent assessments" htmlFor="s-conc">
          <Input id="s-conc" inputMode="numeric" value={conc} onChange={(e) => setConc(e.target.value)} />
        </Field>
        <Field label="Max deep assessments" htmlFor="s-deep">
          <Input id="s-deep" inputMode="numeric" value={deep} onChange={(e) => setDeep(e.target.value)} />
        </Field>
        <Field label="Owner identity (recorded on risk acceptances)" htmlFor="s-owner">
          <Input id="s-owner" value={owner} onChange={(e) => setOwner(e.target.value)} />
        </Field>
        <label className="flex items-center gap-2 pt-5 text-sm">
          <input type="checkbox" checked={keepAwake} onChange={(e) => setKeepAwake(e.target.checked)} />
          Keep the Mac awake during dynamic sessions
        </label>
      </div>
      <div className="mt-3 flex items-center gap-2">
        <Button onClick={() => void save()}>Save settings</Button>
        {msg && <Notice tone={msg.tone}>{msg.text}</Notice>}
      </div>
    </Card>
  );
}

export default function SettingsPage() {
  const s = useApi<Settings>("/api/v1/settings");
  const tools = useApi<Tools>("/api/v1/tools");
  const dash = useApi<Dash>("/api/v1/dashboard");
  const [confirm, setConfirm] = useState("");
  const [msg, setMsg] = useState<{ tone: "ok" | "bad"; text: string } | null>(null);
  async function shutdown() {
    try {
      await api("/api/v1/service/shutdown", { method: "POST", body: { stop_assessments: false } });
      setMsg({
        tone: "ok",
        text: "Shutdown requested. Running assessments continue in their own processes. Restart with `safe console`.",
      });
    } catch (e) {
      setMsg({ tone: "bad", text: e instanceof ApiError ? `${e.code}: ${e.message}` : "request failed" });
    }
  }
  if (s.error) return <Notice tone="bad">{s.error.message}</Notice>;
  if (!s.data) return <p className="text-sm text-muted-foreground">Loading…</p>;
  return (
    <div className="space-y-4">
      <PageTitle
        title="Settings"
        subtitle="A validated, owner-editable subset; everything else goes through the CLI or config.yaml."
      />
      <Notice tone="info">
        {s.data.how_to_change}. Browser storage: {s.data.browser_storage}.
      </Notice>
      <EditableSettings s={s.data} onSaved={() => void s.reload()} />
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="AI preferences and budgets">
          <Kv k="Enabled providers" v={s.data.ai.enabled_providers.join(", ")} />
          {Object.entries(s.data.ai.routes).map(([role, r]) => (
            <Kv key={role} k={role} v={`${r.provider} · ${r.model} · ${r.effort}`} />
          ))}
          {Object.entries(s.data.ai.budget).map(([k, v]) => (
            <Kv key={k} k={k} v={<Mono>{cleanText(v, 80)}</Mono>} />
          ))}
          <p className="mt-2 text-xs text-muted-foreground">
            Real inference stays disabled; additional metered spending is USD 0 unless the owner records an
            authorization.
          </p>
        </Card>
        <Card title="Tooling">
          <Table>
            <thead>
              <tr>
                <th>Tool</th>
                <th>Version</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {(tools.data?.tools ?? []).map((t, i) => (
                <tr key={i}>
                  <td>{t.tool_id ?? t.id}</td>
                  <td>{t.version ?? "—"}</td>
                  <td>
                    <Badge tone={t.available || t.installed ? "ok" : "muted"}>
                      {t.available || t.installed ? "verified" : "missing"}
                    </Badge>
                  </td>
                </tr>
              ))}
            </tbody>
          </Table>
          <p className="mt-2 text-xs text-muted-foreground">
            Runtime images (browser, ZAP): Targets and isolation page · `safe runtime tools status`.
          </p>
        </Card>
        <Section title="Assessment defaults (concurrency)" data={s.data.concurrency} />
        <Section title="Supervision" data={s.data.supervision} />
        <Section title="Authorized target roots" data={s.data.targets} />
        <Card title="Storage">
          {Object.entries(s.data.storage).map(([k, v]) => (
            <Kv key={k} k={k} v={<Mono>{cleanText(v, 200)}</Mono>} />
          ))}
          <Kv
            k="Evidence free"
            v={`${bytes(dash.data?.storage.free_bytes)} of ${bytes(dash.data?.storage.total_bytes)} (measured)`}
          />
        </Card>
        <Section title="Runtime" data={s.data.runtime} />
        <Card title="Service operation">
          {Object.entries(s.data.service).map(([k, v]) => (
            <Kv key={k} k={k} v={<Mono>{cleanText(v, 120)}</Mono>} />
          ))}
          <div className="mt-3 space-y-2 border-t pt-3">
            <p className="text-xs text-muted-foreground">
              Stops the local service (this console). Assessments keep running. Type SHUTDOWN to enable.
            </p>
            <div className="flex gap-2">
              <Input
                aria-label="Shutdown confirmation"
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
                placeholder="SHUTDOWN"
              />
              <Button variant="destructive" disabled={confirm !== "SHUTDOWN"} onClick={() => void shutdown()}>
                Stop service
              </Button>
            </div>
            {msg && <Notice tone={msg.tone}>{msg.text}</Notice>}
          </div>
        </Card>
      </div>
    </div>
  );
}
