"use client";

import { useState } from "react";
import { api, ApiError, useApi } from "@/lib/api";
import { bytes, cleanText } from "@/lib/format";
import { Badge, Button, Card, Input, Kv, Mono, Notice, Table } from "@/components/ui/core";
import { PageTitle } from "@/components/common";

type Settings = {
  read_only: boolean;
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
        subtitle="Read-only in M6. Configuration changes go through the CLI or config.yaml."
      />
      <Notice tone="info">
        {s.data.how_to_change}. Browser storage: {s.data.browser_storage}.
      </Notice>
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
