"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useCallback, useEffect, useRef, useState } from "react";
import { api, ApiError, useApi, useEvents, type SafeEvent } from "@/lib/api";
import { announce } from "@/lib/announce";
import { cleanText, countedProgress, duration, ageSeconds } from "@/lib/format";
import {
  Badge,
  Button,
  Card,
  Empty,
  Field,
  Input,
  Kv,
  Mono,
  Notice,
  Select,
  Table,
  Textarea,
} from "@/components/ui/core";
import { PageTitle, SimulatedTag, StateBadge } from "@/components/common";

type Status = {
  assessment_id: string;
  target: string;
  depth: string;
  mode: string;
  simulated: boolean;
  security_verdict: string;
  state: string;
  state_reason: string | null;
  run_epoch: number;
  activity: { indicator: string; detail: string };
  cleanup_status: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  last_progress_age_seconds: number | null;
  work_units: { completed: number; total: number; by_state: Record<string, number> };
  phases: {
    phase: string;
    title?: string;
    state: string;
    availability?: string;
    simulated?: boolean;
    reason?: string;
  }[];
  runner: { pid: number; state: string; identity_verified_alive: boolean; heartbeat_age_seconds: number | null } | null;
  active_workers: {
    worker_id: string;
    state: string;
    adapter: string;
    heartbeat_age_seconds: number | null;
    last_progress_age_seconds: number | null;
  }[];
  outcome: {
    final_state: string;
    security_verdict: string;
    limitations: string[];
    statistics: Record<string, unknown>;
  } | null;
  recent_warnings: { created_at: string; type: string; payload: Record<string, unknown> }[];
  snapshot_commit: string;
  capabilities: { stop: boolean; force_stop: boolean; resume: boolean; retry_failed: boolean };
  scanners: {
    adapter_id: string;
    tool_id: string | null;
    tool_version: string | null;
    outcome: string;
    reason: string | null;
  }[];
  models: { provider: string; requested_model: string; effective_models: string[]; requests: number }[];
  findings_summary: { total: number; by_severity: Record<string, number> };
  dynamic_sessions: { id: string; state: string; selected_policy: string }[];
  ai_sessions: { id: string; state: string; provider: string; simulated: boolean }[];
};

const INDICATOR_TONE: Record<string, "ok" | "warn" | "bad" | "info" | "muted"> = {
  active: "ok",
  active_no_recent_progress: "warn",
  suspected_stall: "bad",
  runner_missing: "bad",
  waiting_for_approval: "warn",
  waiting_for_dependency: "warn",
  stopping: "warn",
  completed: "ok",
  completed_with_limitations: "warn",
  failed: "bad",
  interrupted: "bad",
  stopped: "muted",
  queued: "info",
  not_started: "muted",
};

function Monitor() {
  const id = useSearchParams().get("id") ?? "";
  const { data, error, reload } = useApi<Status>(
    id ? `/api/v1/assessments/${encodeURIComponent(id)}/overview` : null,
    3000,
  );
  const [events, setEvents] = useState<SafeEvent[]>([]);
  const [msg, setMsg] = useState<{ tone: "ok" | "bad"; text: string } | null>(null);
  const [forceText, setForceText] = useState("");
  const onEvent = useCallback((e: SafeEvent) => {
    setEvents((prev) => (prev.some((x) => x.seq === e.seq) ? prev : [...prev.slice(-299), e]));
  }, []);
  const sse = useEvents(id || undefined, onEvent);
  // Announce state changes (not the initial load) to screen readers (WCAG 4.1.3).
  const lastState = useRef<string | null>(null);
  const state = data?.state ?? null;
  useEffect(() => {
    if (state && lastState.current && lastState.current !== state) announce(`Assessment state is now ${state}`);
    if (state) lastState.current = state;
  }, [state]);

  async function act(path: string, body: unknown) {
    setMsg(null);
    try {
      await api(path, { method: "POST", body });
      setMsg({ tone: "ok", text: "Request accepted by the SAFE service." });
      await reload();
    } catch (e) {
      setMsg({ tone: "bad", text: e instanceof ApiError ? `${e.code}: ${e.message}` : "request failed" });
    }
  }

  if (!id) return <Notice tone="warn">No assessment selected.</Notice>;
  if (error) return <Notice tone="bad">{error.message}</Notice>;
  if (!data) return <p className="text-sm text-muted-foreground">Loading…</p>;
  const elapsed = data.started_at ? ageSeconds(data.started_at) : null;
  const finished =
    data.finished_at && data.started_at ? (Date.parse(data.finished_at) - Date.parse(data.started_at)) / 1000 : null;
  const base = `/api/v1/assessments/${encodeURIComponent(id)}`;
  return (
    <div className="space-y-4">
      <PageTitle
        title={`Assessment ${data.assessment_id}`}
        subtitle={`${data.target} · ${data.mode} · ${data.depth} · commit ${data.snapshot_commit.slice(0, 12)}`}
        actions={
          <div className="flex items-center gap-2">
            <StateBadge state={data.state} />
            <SimulatedTag simulated={data.simulated} />
          </div>
        }
      />
      {msg && <Notice tone={msg.tone}>{msg.text}</Notice>}
      {sse.expired && (
        <Notice tone="bad">
          Your session expired. Run <code>safe console</code> again to sign in.
        </Notice>
      )}
      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Activity">
          <p>
            <Badge tone={INDICATOR_TONE[data.activity.indicator] ?? "muted"}>
              {data.activity.indicator.replaceAll("_", " ")}
            </Badge>
          </p>
          <p className="mt-1 text-sm text-muted-foreground">{data.activity.detail}</p>
          <Kv
            k="Work units"
            v={countedProgress(data.work_units.completed, data.work_units.total) ?? "not yet planned"}
          />
          <Kv k="Elapsed" v={duration(finished ?? elapsed)} />
          <Kv
            k="Last progress"
            v={data.last_progress_age_seconds === null ? "—" : `${Math.round(data.last_progress_age_seconds)}s ago`}
          />
          <Kv
            k="Runner"
            v={
              data.runner
                ? `pid ${data.runner.pid} · ${data.runner.state} · heartbeat ${data.runner.heartbeat_age_seconds ?? "—"}s`
                : "none"
            }
          />
          <Kv
            k="Event stream"
            v={<Badge tone={sse.connected ? "ok" : "warn"}>{sse.connected ? "connected" : "reconnecting"}</Badge>}
          />
          <Kv k="Verdict" v={<Badge tone="muted">{data.security_verdict}</Badge>} />
        </Card>
        <Card title="Controls">
          <div className="flex flex-wrap gap-2">
            {data.capabilities.stop && (
              <Button variant="outline" onClick={() => act(`${base}/stop`, {})}>
                Stop
              </Button>
            )}
            {data.capabilities.resume && <Button onClick={() => act(`${base}/resume`, {})}>Resume</Button>}
            {data.capabilities.retry_failed && (
              <Button variant="outline" onClick={() => act(`${base}/resume`, { retry_failed: true })}>
                Retry failed units
              </Button>
            )}
          </div>
          {data.capabilities.force_stop && (
            <div className="mt-3 space-y-2">
              <p className="text-xs text-muted-foreground">
                Force stop terminates SAFE-owned processes immediately. Type FORCE STOP to enable.
              </p>
              <div className="flex gap-2">
                <Input
                  aria-label="Force stop confirmation"
                  value={forceText}
                  onChange={(e) => setForceText(e.target.value)}
                  placeholder="FORCE STOP"
                />
                <Button
                  variant="destructive"
                  disabled={forceText !== "FORCE STOP"}
                  onClick={() => act(`${base}/stop`, { force: true, confirm_force: true })}
                >
                  Force stop
                </Button>
              </div>
            </div>
          )}
          {!data.capabilities.stop && !data.capabilities.resume && (
            <p className="text-sm text-muted-foreground">No lifecycle action applies in state {data.state}.</p>
          )}
        </Card>
        <Card
          title="Findings"
          actions={
            <Link className="text-xs text-primary" href={`/findings?assessment=${encodeURIComponent(id)}`}>
              Open
            </Link>
          }
        >
          <p className="text-3xl font-semibold">{data.findings_summary.total}</p>
          <div className="mt-1 flex flex-wrap gap-1">
            {Object.entries(data.findings_summary.by_severity).map(([k, v]) => (
              <Badge key={k}>
                {k}: {v}
              </Badge>
            ))}
          </div>
        </Card>
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Phases">
          <Table>
            <thead>
              <tr>
                <th>Phase</th>
                <th>State</th>
                <th>Availability</th>
              </tr>
            </thead>
            <tbody>
              {data.phases.map((p) => (
                <tr key={p.phase}>
                  <td>{p.title ?? p.phase}</td>
                  <td>
                    <StateBadge state={p.state} />
                  </td>
                  <td className="text-xs">
                    {p.availability ?? "—"} {p.simulated ? <SimulatedTag simulated /> : null}
                    <div className="text-muted-foreground">{p.reason}</div>
                  </td>
                </tr>
              ))}
            </tbody>
          </Table>
        </Card>
        <Card title="Workers, scanners and models">
          {data.active_workers.length === 0 ? (
            <p className="text-sm text-muted-foreground">No active workers.</p>
          ) : (
            <ul className="space-y-1 text-sm">
              {data.active_workers.map((w) => (
                <li key={w.worker_id}>
                  <Mono>{w.adapter}</Mono> {w.state} · heartbeat {w.heartbeat_age_seconds ?? "—"}s · progress{" "}
                  {w.last_progress_age_seconds ?? "—"}s
                </li>
              ))}
            </ul>
          )}
          <h3 className="mt-3 text-xs font-semibold text-muted-foreground">Scanner identity</h3>
          {data.scanners.length === 0 ? (
            <p className="text-sm text-muted-foreground">No scanner runs.</p>
          ) : (
            <Table>
              <thead>
                <tr>
                  <th>Adapter</th>
                  <th>Tool</th>
                  <th>Outcome</th>
                </tr>
              </thead>
              <tbody>
                {data.scanners.map((s, i) => (
                  <tr key={`${s.adapter_id}-${i}`}>
                    <td>{s.adapter_id}</td>
                    <td>
                      {s.tool_id ?? "—"} {s.tool_version ?? ""}
                    </td>
                    <td>
                      {s.outcome}
                      <div className="text-xs text-muted-foreground">{cleanText(s.reason, 200)}</div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </Table>
          )}
          <h3 className="mt-3 text-xs font-semibold text-muted-foreground">Requested and effective models</h3>
          {data.models.length === 0 ? (
            <p className="text-sm text-muted-foreground">No model requests (real inference disabled).</p>
          ) : (
            <Table>
              <thead>
                <tr>
                  <th>Provider</th>
                  <th>Requested</th>
                  <th>Effective</th>
                  <th>Requests</th>
                </tr>
              </thead>
              <tbody>
                {data.models.map((m, i) => (
                  <tr key={i}>
                    <td>{m.provider}</td>
                    <td>{m.requested_model}</td>
                    <td>{m.effective_models.length ? m.effective_models.join(", ") : "—"}</td>
                    <td>{m.requests}</td>
                  </tr>
                ))}
              </tbody>
            </Table>
          )}
        </Card>
      </div>
      {data.mode === "static" && (data.state === "COMPLETED" || data.state === "COMPLETED_WITH_LIMITATIONS") && (
        <DynamicStart assessmentId={id} />
      )}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="AI and dynamic sessions">
          {data.ai_sessions.length + data.dynamic_sessions.length === 0 ? (
            <p className="text-sm text-muted-foreground">None.</p>
          ) : (
            <ul className="space-y-1 text-sm">
              {data.ai_sessions.map((s) => (
                <li key={s.id}>
                  <Mono>{s.id}</Mono> AI ({s.provider}) <StateBadge state={s.state} />{" "}
                  <SimulatedTag simulated={s.simulated} />
                </li>
              ))}
              {data.dynamic_sessions.map((s) => (
                <li key={s.id}>
                  <Link className="text-primary" href={`/dynamic?id=${encodeURIComponent(s.id)}`}>
                    <Mono>{s.id}</Mono>
                  </Link>{" "}
                  dynamic {s.selected_policy} <StateBadge state={s.state} />
                </li>
              ))}
            </ul>
          )}
        </Card>
        <Card title="Outcome and limitations">
          {data.outcome ? (
            <ul className="list-disc space-y-1 pl-5 text-sm">
              {data.outcome.limitations.map((l, i) => (
                <li key={i}>{cleanText(l, 500)}</li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-muted-foreground">Not finished.</p>
          )}
        </Card>
      </div>
      <Card title={`Live events (${events.length})`}>
        {events.length === 0 ? (
          <Empty>Waiting for events… (replayed from the durable log on reconnect)</Empty>
        ) : (
          <ol className="max-h-96 space-y-0.5 overflow-y-auto font-mono text-xs" aria-live="polite">
            {events
              .slice()
              .reverse()
              .map((e) => (
                <li key={e.seq} className="break-all">
                  <span className="text-muted-foreground">
                    #{e.seq} {e.created_at}
                  </span>{" "}
                  <Badge tone={e.level === "error" ? "bad" : e.level === "warning" ? "warn" : "muted"}>{e.type}</Badge>{" "}
                  {cleanText(e.payload, 400)}
                </li>
              ))}
          </ol>
        )}
      </Card>
    </div>
  );
}

function DynamicStart({ assessmentId }: { assessmentId: string }) {
  const [spec, setSpec] = useState("");
  const [manifest, setManifest] = useState("");
  const [policy, setPolicy] = useState("P2");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{ tone: "ok" | "bad"; text: string; id?: string } | null>(null);
  async function start() {
    setBusy(true);
    setResult(null);
    try {
      const st = await api<{ session_id: string; state: string; state_reason: string | null }>(
        "/api/v1/dynamic/sessions",
        {
          method: "POST",
          body: { assessment: assessmentId, runtime_spec: spec, manifest, policy },
        },
      );
      setResult({
        tone: st.state === "READY" ? "ok" : "bad",
        text: `Session ${st.session_id}: ${st.state} ${st.state_reason ?? ""}`,
        id: st.session_id,
      });
    } catch (e) {
      setResult({ tone: "bad", text: e instanceof ApiError ? `${e.code}: ${e.message}` : "request failed" });
    } finally {
      setBusy(false);
    }
  }
  return (
    <Card title="Dynamic testing (runtime target)">
      <p className="mb-2 text-sm text-muted-foreground">
        Paste the owner-provided runtime specification and authorization manifest v2 (YAML or JSON). SAFE builds an
        isolated replica, verifies isolation and target identity, and shows the session before anything runs. The policy
        level is capped by the manifest; production targets are limited to P1/P2.
      </p>
      <div className="grid gap-3 lg:grid-cols-2">
        <Field label="Runtime specification" htmlFor="dyn-spec">
          <Textarea id="dyn-spec" value={spec} onChange={(e) => setSpec(e.target.value)} />
        </Field>
        <Field label="Authorization manifest v2" htmlFor="dyn-manifest">
          <Textarea id="dyn-manifest" value={manifest} onChange={(e) => setManifest(e.target.value)} />
        </Field>
      </div>
      <div className="mt-3 flex flex-wrap items-end gap-2">
        <Field label="Policy" htmlFor="dyn-policy">
          <Select id="dyn-policy" value={policy} onChange={(e) => setPolicy(e.target.value)}>
            {["P1", "P2", "P3", "P4", "P5"].map((p) => (
              <option key={p} value={p}>
                {p}
              </option>
            ))}
          </Select>
        </Field>
        <Button disabled={busy || !spec.trim() || !manifest.trim()} onClick={() => void start()}>
          {busy ? "Provisioning…" : "Provision and verify"}
        </Button>
      </div>
      {result && (
        <div className="mt-3">
          <Notice tone={result.tone}>{cleanText(result.text, 600)}</Notice>
          {result.id && (
            <Link
              className="mt-2 inline-block text-sm text-primary"
              href={`/dynamic?id=${encodeURIComponent(result.id)}`}
            >
              Open session
            </Link>
          )}
        </div>
      )}
    </Card>
  );
}

export default function Page() {
  return (
    <Suspense fallback={<p className="text-sm text-muted-foreground">Loading…</p>}>
      <Monitor />
    </Suspense>
  );
}
