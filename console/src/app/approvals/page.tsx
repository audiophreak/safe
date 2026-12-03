"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";
import { api, ApiError, useApi, useNow } from "@/lib/api";
import { cleanText } from "@/lib/format";
import { Badge, Button, Card, Empty, Field, Input, Kv, Mono, Notice, Select, Textarea } from "@/components/ui/core";
import { AssessmentLink, PageTitle, StateBadge } from "@/components/common";

type Approval = {
  approval_id: string;
  session_id: string;
  assessment_id: string;
  state: string;
  finding_id: string;
  action_id: string | null;
  operation: string;
  parameters: Record<string, unknown>;
  steps: string[];
  payload_class: string;
  policy: "P4" | "P5" | string;
  risk_class: string;
  preliminary_severity: string;
  confidence: string;
  confidence_rationale: string;
  evidence_ids: string[];
  destinations: string[];
  identities_used: string[];
  not_covered: string[];
  target_identity: string;
  environment_class: string;
  expected_effects: string[];
  potential_side_effects: string[];
  data_modification: string;
  resource_limits: Record<string, number>;
  expires_at: string;
  created_at: string;
  binding_sha256: string;
  superseded_by: string | null;
  max_executions: number;
  proposer: { kind: string; id: string; effective_model?: string };
  decisions: { decision?: string; actor: string; at?: string }[];
};

const DECIDABLE = new Set(["PENDING"]);

function Queue() {
  const focus = useSearchParams().get("id");
  const [filter, setFilter] = useState("PENDING");
  const [result, setResult] = useState<{ tone: "ok" | "bad"; text: string } | null>(null);
  const { data, error, reload } = useApi<{ approvals: Approval[] }>(
    `/api/v1/approvals${filter ? `?state=${encodeURIComponent(filter)}` : ""}`,
    4000,
  );
  if (error) return <Notice tone="bad">{error.message}</Notice>;
  const items = (data?.approvals ?? []).filter((a) => !focus || a.approval_id === focus || filter !== "");
  return (
    <div className="space-y-4">
      <PageTitle
        title="Approval queue"
        subtitle="Owner decisions on proposed exploit validations. The backend re-checks every decision; this page only displays."
        actions={
          <Field label="State" htmlFor="apr-filter">
            <Select id="apr-filter" value={filter} onChange={(e) => setFilter(e.target.value)}>
              <option value="PENDING">Pending</option>
              <option value="">All</option>
              <option value="APPROVED">Approved</option>
              <option value="EXECUTED">Executed</option>
              <option value="DENIED">Denied</option>
              <option value="DECLINED_REPORT_ONLY">Report only</option>
              <option value="REVOKED">Revoked</option>
              <option value="EXPIRED">Expired</option>
              <option value="CANCELLED">Cancelled</option>
            </Select>
          </Field>
        }
      />
      <Notice tone="info">
        P4 actions need your approval for this exact action. P5 actions may only run inside a P5 rule of the
        authorization manifest and are shown here when the rule does not cover them. Each approval binds to the exact
        procedure, target identity, limits and manifest; any change voids it.
      </Notice>
      {result && (
        <div aria-live="polite">
          <Notice tone={result.tone}>{result.text}</Notice>
        </div>
      )}
      {!data ? (
        <p className="text-sm text-muted-foreground">Loading…</p>
      ) : items.length === 0 ? (
        <Card>
          <Empty>No approval requests in this view.</Empty>
        </Card>
      ) : (
        items.map((a) => (
          <ApprovalCard
            key={a.approval_id}
            a={a}
            onDone={reload}
            onResult={setResult}
            highlighted={a.approval_id === focus}
          />
        ))
      )}
    </div>
  );
}

type Result = { tone: "ok" | "bad"; text: string };

function ApprovalCard({
  a,
  onDone,
  onResult,
  highlighted,
}: {
  a: Approval;
  onDone: () => Promise<void>;
  onResult: (r: Result) => void;
  highlighted: boolean;
}) {
  const [confirm, setConfirm] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const now = useNow(5000);
  const expired = Date.parse(a.expires_at) <= now;
  async function decide(decision: string) {
    setBusy(true);
    try {
      const r = await api<{ state: string }>(`/api/v1/approvals/${encodeURIComponent(a.approval_id)}/decision`, {
        method: "POST",
        body: { decision, confirm: confirm || null, note },
      });
      onResult({ tone: "ok", text: `${a.approval_id} (${a.operation}) — Recorded: ${r.state}` });
      setConfirm("");
    } catch (e) {
      // conflicts (expired, revoked, consumed, changed, decided in another tab) come from the backend
      onResult({
        tone: "bad",
        text: `${a.approval_id}: ${e instanceof ApiError ? `${e.code}: ${e.message}` : "request failed"}`,
      });
    } finally {
      setBusy(false);
      await onDone();
    }
  }
  const pending = DECIDABLE.has(a.state) && !expired;
  return (
    <Card
      className={highlighted ? "ring-2 ring-primary" : undefined}
      title={
        <span className="flex flex-wrap items-center gap-2">
          <Mono>{a.approval_id}</Mono>
          <Badge tone={a.policy === "P5" ? "bad" : "warn"}>
            {a.policy === "P5" ? "P5 autonomous-rule action" : "P4 owner approval"}
          </Badge>
          <StateBadge state={expired && a.state === "PENDING" ? "EXPIRED" : a.state} />
        </span>
      }
      actions={
        <Link className="text-xs text-primary" href={`/dynamic?id=${encodeURIComponent(a.session_id)}`}>
          Session
        </Link>
      }
    >
      <div className="grid gap-4 lg:grid-cols-2">
        <div>
          <h3 className="mb-1 text-xs font-semibold text-muted-foreground">Exact action</h3>
          <Kv k="Operation" v={<Mono>{a.operation}</Mono>} />
          <Kv k="Parameters" v={<Mono>{cleanText(a.parameters, 600)}</Mono>} />
          <Kv
            k="Steps"
            v={
              <ol className="list-decimal pl-4 text-xs">
                {a.steps.map((s, i) => (
                  <li key={i}>{cleanText(s, 300)}</li>
                ))}
              </ol>
            }
          />
          <Kv k="Payload class" v={a.payload_class} />
          <Kv k="Risk class" v={a.risk_class} />
          <Kv k="Data modification" v={a.data_modification} />
          <Kv k="Proposer" v={`${a.proposer.kind}:${a.proposer.id} ${a.proposer.effective_model ?? ""} (simulated)`} />
        </div>
        <div>
          <h3 className="mb-1 text-xs font-semibold text-muted-foreground">Target, scope and limits</h3>
          <Kv k="Assessment" v={<AssessmentLink id={a.assessment_id} />} />
          <Kv k="Target identity" v={<Mono>{a.target_identity.slice(0, 24)}</Mono>} />
          <Kv k="Environment" v={a.environment_class} />
          <Kv
            k="Destinations"
            v={a.destinations.map((d) => (
              <Mono key={d}>{d}</Mono>
            ))}
          />
          <Kv k="Identities" v={a.identities_used.length ? a.identities_used.join(", ") : "none"} />
          <Kv k="Limits" v={<Mono>{cleanText(a.resource_limits, 300)}</Mono>} />
          <Kv k="Executions" v={`at most ${a.max_executions}`} />
          <Kv k="Expires" v={`${a.expires_at}${expired ? " (expired)" : ""}`} />
        </div>
        <div>
          <h3 className="mb-1 text-xs font-semibold text-muted-foreground">Evidence and finding</h3>
          <Kv k="Finding" v={<Mono>{a.finding_id}</Mono>} />
          <Kv k="Severity / confidence" v={`${a.preliminary_severity} / ${a.confidence}`} />
          <Kv k="Rationale" v={cleanText(a.confidence_rationale, 500)} />
          <Kv
            k="Evidence"
            v={a.evidence_ids.map((e) => (
              <Link
                key={e}
                className="mr-1 text-primary"
                href={`/findings?assessment=${encodeURIComponent(a.assessment_id)}&evidence=${encodeURIComponent(e)}`}
              >
                <Mono>{e}</Mono>
              </Link>
            ))}
          />
        </div>
        <div>
          <h3 className="mb-1 text-xs font-semibold text-muted-foreground">Effects and risks</h3>
          <ul className="list-disc pl-5 text-sm">
            {a.expected_effects.map((x, i) => (
              <li key={i}>{cleanText(x, 300)}</li>
            ))}
          </ul>
          <p className="mt-1 text-xs font-semibold text-muted-foreground">Potential side effects</p>
          <ul className="list-disc pl-5 text-sm">
            {a.potential_side_effects.map((x, i) => (
              <li key={i}>{cleanText(x, 300)}</li>
            ))}
          </ul>
          {a.not_covered.length > 0 && (
            <p className="mt-1 text-xs text-muted-foreground">
              Not covered: {a.not_covered.map((x) => cleanText(x, 200)).join("; ")}
            </p>
          )}
        </div>
      </div>
      {pending ? (
        <div className="mt-4 space-y-2 border-t pt-3">
          <Field
            label={`Type the confirmation code to approve (shown by \`safe approvals list\` and here: ${a.binding_sha256.slice(0, 12)})`}
            htmlFor={`c-${a.approval_id}`}
          >
            <Input
              id={`c-${a.approval_id}`}
              value={confirm}
              autoComplete="off"
              onChange={(e) => setConfirm(e.target.value.trim())}
              placeholder="confirmation code"
            />
          </Field>
          <Field label="Note (optional, recorded)" htmlFor={`n-${a.approval_id}`}>
            <Textarea
              id={`n-${a.approval_id}`}
              className="min-h-12"
              value={note}
              onChange={(e) => setNote(e.target.value)}
            />
          </Field>
          <div className="flex flex-wrap gap-2">
            <Button disabled={busy || confirm !== a.binding_sha256.slice(0, 12)} onClick={() => void decide("approve")}>
              Approve exactly this action
            </Button>
            <Button variant="outline" disabled={busy} onClick={() => void decide("report_only")}>
              Report only
            </Button>
            <Button variant="outline" disabled={busy} onClick={() => void decide("deny")}>
              Deny
            </Button>
            <Button variant="destructive" disabled={busy} onClick={() => void decide("stop_assessment")}>
              Stop the session
            </Button>
          </div>
        </div>
      ) : a.state === "APPROVED" ? (
        <div className="mt-4 border-t pt-3">
          <Button variant="destructive" disabled={busy} onClick={() => void decide("revoke")}>
            Revoke approval
          </Button>
        </div>
      ) : null}
      {a.decisions.length > 0 && (
        <p className="mt-3 text-xs text-muted-foreground">
          Decisions: {a.decisions.map((d) => `${d.decision ?? "?"} by ${d.actor}`).join("; ")}
        </p>
      )}
    </Card>
  );
}

export default function Page() {
  return (
    <Suspense fallback={<p className="text-sm text-muted-foreground">Loading…</p>}>
      <Queue />
    </Suspense>
  );
}
