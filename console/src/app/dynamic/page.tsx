"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";
import { api, ApiError, useApi } from "@/lib/api";
import { cleanText } from "@/lib/format";
import { Badge, Button, Card, Empty, Kv, Mono, Notice, Table } from "@/components/ui/core";
import { AssessmentLink, PageTitle, StateBadge } from "@/components/common";

type Dyn = {
  session_id: string;
  assessment_id: string;
  environment_class: string | null;
  production_restricted: boolean;
  state: string;
  state_reason: string | null;
  selected_policy: string;
  provider: string;
  manifest_sha256: string;
  round: number;
  environment: {
    id: string;
    state: string;
    state_reason: string | null;
    isolation: string;
    isolation_result: string | null;
    isolation_failures: string[] | null;
    replica_limitations: string[] | null;
  } | null;
  actions: {
    id: string;
    seq: number;
    round: number;
    origin: string;
    operation: string;
    policy_level: string;
    decision: string;
    decision_reason: string;
    state: string;
    approval_id: string | null;
    error: string | null;
  }[];
  findings: {
    id: string;
    finding_class: string;
    location: string;
    title: string;
    severity: string;
    status: string;
    validation_state: string;
    production_applicability: string;
  }[];
  approvals: { approval_id: string; state: string; operation: string; finding_id: string; expires_at: string }[];
  limitations: string[];
  label: string;
};

type Scope = {
  selected_policy: string;
  ceiling: string;
  effective_policy: string;
  environment_class: string | null;
  production_restricted: boolean;
  manifest_seconds_remaining: number | null;
  manifest: {
    scope: string | null;
    authorized_by: string | null;
    valid_until: string | null;
    environments: { id: string; environment_class: string; policy_ceiling: string }[];
    production_authorization: boolean;
  };
  p5_rules: {
    id: string;
    environment_id: string;
    technique_classes: string[];
    targets: string[];
    max_actions: number;
    window_end: string;
  }[];
  p5_note: string;
};

function ScopePanel({ id }: { id: string }) {
  const { data } = useApi<Scope>(`/api/v1/dynamic/sessions/${encodeURIComponent(id)}/scope`, 30000);
  if (!data) return null;
  const hours = data.manifest_seconds_remaining === null ? null : Math.floor(data.manifest_seconds_remaining / 3600);
  return (
    <Card title="Scope and effective limits">
      <div data-testid="scope" className="grid gap-3 lg:grid-cols-3">
        <div className="text-sm">
          <Kv k="Selected policy" v={data.selected_policy} />
          <Kv k="Ceiling (manifest/environment)" v={data.ceiling} />
          <Kv k="Effective policy" v={<Badge tone="info">{data.effective_policy}</Badge>} />
          <Kv k="Environment class" v={cleanText(data.environment_class, 60)} />
          <Kv k="Production authorization" v={data.manifest.production_authorization ? "present" : "none"} />
          <Kv
            k="Manifest expiry"
            v={
              hours === null
                ? cleanText(data.manifest.valid_until, 40)
                : hours < 0
                  ? "expired"
                  : `${cleanText(data.manifest.valid_until, 40)} (in ${hours} h)`
            }
          />
        </div>
        <div className="text-sm lg:col-span-2">
          <p className="font-medium">P5 pre-authorization rules</p>
          {data.p5_rules.length === 0 ? (
            <p className="text-xs text-muted-foreground">No P5 rules: autonomous validation is not authorized.</p>
          ) : (
            <ul className="space-y-1 text-xs">
              {data.p5_rules.map((r) => (
                <li key={r.id}>
                  <Mono>{cleanText(r.id, 60)}</Mono> · environment {cleanText(r.environment_id, 60)} · techniques{" "}
                  {cleanText((r.technique_classes ?? []).join(", "), 200)} · targets{" "}
                  {cleanText((r.targets ?? []).join(", "), 200)} · at most {r.max_actions} actions · until{" "}
                  {cleanText(r.window_end, 40)}
                </li>
              ))}
            </ul>
          )}
          <p className="mt-1 text-xs text-muted-foreground">{data.p5_note}</p>
        </div>
      </div>
    </Card>
  );
}

function DynamicSession() {
  const id = useSearchParams().get("id") ?? "";
  const { data, error, reload } = useApi<Dyn>(id ? `/api/v1/dynamic/sessions/${encodeURIComponent(id)}` : null, 3000);
  const [msg, setMsg] = useState<{ tone: "ok" | "bad"; text: string } | null>(null);
  async function act(suffix: string, body: unknown = {}) {
    setMsg(null);
    try {
      await api(`/api/v1/dynamic/sessions/${encodeURIComponent(id)}/${suffix}`, { method: "POST", body });
      setMsg({ tone: "ok", text: "Request accepted by the SAFE service." });
      await reload();
    } catch (e) {
      setMsg({ tone: "bad", text: e instanceof ApiError ? `${e.code}: ${e.message}` : "request failed" });
    }
  }
  if (!id) return <Notice tone="warn">No dynamic session selected.</Notice>;
  if (error) return <Notice tone="bad">{error.message}</Notice>;
  if (!data) return <p className="text-sm text-muted-foreground">Loading…</p>;
  const runnable = data.state === "READY" || data.state === "WAITING_FOR_APPROVAL";
  const stoppable = ["READY", "RUNNING", "WAITING_FOR_APPROVAL", "PREPARING"].includes(data.state);
  return (
    <div className="space-y-4">
      <PageTitle
        title={`Dynamic session ${data.session_id}`}
        subtitle={cleanText(data.label, 200)}
        actions={
          <div className="flex items-center gap-2">
            <StateBadge state={data.state} />
            <Badge tone="info">{data.selected_policy}</Badge>
          </div>
        }
      />
      {data.production_restricted && (
        <Notice tone="bad">
          PRODUCTION target: only P1/P2 non-invasive checks named in the production authorization may run. Active
          probing, exploit validation, browser and ZAP scans are refused by the engine.
        </Notice>
      )}
      <Notice tone="warn">
        Proposals come from the deterministic synthetic provider (SIMULATED reasoning). Runtime evidence is real.
      </Notice>
      {msg && <Notice tone={msg.tone}>{msg.text}</Notice>}
      <ScopePanel id={id} />
      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Session">
          <Kv k="Assessment" v={<AssessmentLink id={data.assessment_id} />} />
          <Kv k="Environment class" v={data.environment_class ?? "unknown"} />
          <Kv k="State reason" v={cleanText(data.state_reason, 300)} />
          <Kv k="Round" v={data.round} />
          <Kv k="Manifest" v={<Mono>{data.manifest_sha256.slice(0, 16)}</Mono>} />
        </Card>
        <Card title="Controls">
          <div className="flex flex-wrap gap-2">
            {runnable && <Button onClick={() => void act("run", { rounds: 3 })}>Run / continue</Button>}
            {stoppable && (
              <Button variant="outline" onClick={() => void act("stop")}>
                Stop
              </Button>
            )}
            {runnable && (
              <Button variant="outline" onClick={() => void act("finish")}>
                Finish without pending validations
              </Button>
            )}
            {data.state === "INTERRUPTED" && <Button onClick={() => void act("resume")}>Resume (fresh replica)</Button>}
          </div>
          <p className="mt-2 text-xs text-muted-foreground">
            Runs in a detached SAFE executor: closing or refreshing this page does not interrupt it.
          </p>
        </Card>
        <Card title="Environment and isolation">
          {data.environment ? (
            <>
              <Kv
                k="Environment"
                v={
                  <Link className="text-primary" href={`/targets?env=${encodeURIComponent(data.environment.id)}`}>
                    <Mono>{data.environment.id}</Mono>
                  </Link>
                }
              />
              <Kv k="State" v={<StateBadge state={data.environment.state.toUpperCase()} />} />
              <Kv
                k="Isolation"
                v={`${data.environment.isolation} → ${data.environment.isolation_result ?? "not verified"}`}
              />
              {data.environment.isolation_failures?.length ? (
                <Kv k="Failures" v={data.environment.isolation_failures.join(", ")} />
              ) : null}
            </>
          ) : (
            <p className="text-sm text-muted-foreground">No SAFE environment (manifest-authorized destination).</p>
          )}
        </Card>
      </div>
      <Card title="Approvals">
        {data.approvals.length === 0 ? (
          <Empty>No approval requests.</Empty>
        ) : (
          <Table>
            <thead>
              <tr>
                <th>Approval</th>
                <th>Operation</th>
                <th>State</th>
                <th>Expires</th>
              </tr>
            </thead>
            <tbody>
              {data.approvals.map((a) => (
                <tr key={a.approval_id}>
                  <td>
                    <Link className="text-primary" href={`/approvals?id=${encodeURIComponent(a.approval_id)}`}>
                      <Mono>{a.approval_id}</Mono>
                    </Link>
                  </td>
                  <td>{a.operation}</td>
                  <td>
                    <StateBadge state={a.state} />
                  </td>
                  <td className="text-xs">{a.expires_at}</td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Card>
      <Card title={`Actions (${data.actions.length})`}>
        <Table>
          <thead>
            <tr>
              <th>#</th>
              <th>Origin</th>
              <th>Operation</th>
              <th>Policy</th>
              <th>Decision</th>
              <th>State</th>
              <th>Detail</th>
            </tr>
          </thead>
          <tbody>
            {data.actions.map((a) => (
              <tr key={a.id}>
                <td>{a.seq}</td>
                <td>{a.origin}</td>
                <td>
                  <Mono>{a.operation}</Mono>
                </td>
                <td>{a.policy_level}</td>
                <td>
                  <Badge tone={a.decision === "denied" ? "bad" : a.decision === "approval_required" ? "warn" : "ok"}>
                    {a.decision}
                  </Badge>
                </td>
                <td>
                  <StateBadge state={a.state} />
                </td>
                <td className="max-w-md text-xs text-muted-foreground">
                  {cleanText(a.error ?? a.decision_reason, 300)}
                </td>
              </tr>
            ))}
          </tbody>
        </Table>
      </Card>
      <Card title={`Runtime findings (${data.findings.length})`}>
        {data.findings.length === 0 ? (
          <Empty>No runtime findings.</Empty>
        ) : (
          <Table>
            <thead>
              <tr>
                <th>Class</th>
                <th>Location</th>
                <th>Title</th>
                <th>Severity</th>
                <th>Status</th>
                <th>Validation</th>
                <th>Production</th>
              </tr>
            </thead>
            <tbody>
              {data.findings.map((f) => (
                <tr key={f.id}>
                  <td>{f.finding_class}</td>
                  <td>
                    <Mono>{cleanText(f.location, 200)}</Mono>
                  </td>
                  <td>{cleanText(f.title, 300)}</td>
                  <td>{f.severity}</td>
                  <td>
                    <Badge
                      tone={f.status === "runtime_confirmed" ? "bad" : f.status === "suspected" ? "warn" : "muted"}
                    >
                      {f.status}
                    </Badge>
                  </td>
                  <td>{f.validation_state}</td>
                  <td className="text-xs">{f.production_applicability}</td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Card>
      <Card title="Limitations">
        {[...(data.limitations ?? []), ...(data.environment?.replica_limitations ?? [])].length === 0 ? (
          <Empty>None recorded yet.</Empty>
        ) : (
          <ul className="list-disc space-y-1 pl-5 text-sm">
            {[...(data.limitations ?? []), ...(data.environment?.replica_limitations ?? [])].map((l, i) => (
              <li key={i}>{cleanText(l, 400)}</li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  );
}

export default function Page() {
  return (
    <Suspense fallback={<p className="text-sm text-muted-foreground">Loading…</p>}>
      <DynamicSession />
    </Suspense>
  );
}
