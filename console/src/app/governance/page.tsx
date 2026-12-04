"use client";

import { useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";
import { api, ApiError, useApi } from "@/lib/api";
import { cleanText } from "@/lib/format";
import { Badge, Button, Card, Empty, Field, Input, Mono, Notice, Select, Table, Textarea } from "@/components/ui/core";
import { PageTitle } from "@/components/common";

type Acceptance = {
  id: string;
  assessment_id: string;
  refs: string[];
  owner_identity: string;
  justification: string;
  compensating_controls: string[];
  residual_risk: string;
  accepted_at: string;
  expires_at: string;
  review_by: string;
  effective_state: string;
  review_overdue: boolean;
  policy_id: string;
  policy_version: string;
};
type Remediation = {
  id: string;
  finding_ref: string;
  origin_assessment_id: string;
  state: string;
  description: string;
  verifications: { assessment_id: string; result: string; basis: { reason?: string }; created_at: string }[];
};
type Finding = { ref: string; title: string; severity: string; confirmation_class: string; disposition: string };
type Report = { findings: Finding[] };
type AssessmentList = { assessments: { id: string; state: string; target?: string; mode: string }[] };

function tone(state: string): "ok" | "warn" | "bad" | "muted" {
  if (state === "active" || state === "fixed_verified") return "ok";
  if (state === "expired" || state === "fix_claimed") return "warn";
  if (state === "revoked" || state === "verification_failed") return "bad";
  return "muted";
}

function Governance() {
  const id = useSearchParams().get("id") ?? "";
  const valid = /^asm_[A-Za-z0-9]{6,64}$/.test(id);
  const list = useApi<AssessmentList>("/api/v1/assessments");
  const acc = useApi<{
    acceptances: Acceptance[];
    policy: { risk_acceptance_max_severity: string; risk_acceptance_max_days: number };
  }>("/api/v1/risk-acceptances");
  const rem = useApi<{ remediation: Remediation[] }>("/api/v1/remediation");
  const report = useApi<Report>(valid ? `/api/v1/assessments/${id}/report` : null);
  const [msg, setMsg] = useState<{ tone: "ok" | "bad"; text: string } | null>(null);
  const [refs, setRefs] = useState<string[]>([]);
  const [form, setForm] = useState({
    justification: "",
    compensating: "",
    residual: "",
    expires: "",
    review: "",
    confirm: "",
  });
  const [disp, setDisp] = useState({ ref: "", disposition: "false_positive", reason: "" });
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [verifyWith, setVerifyWith] = useState<Record<string, string>>({});

  async function act(fn: () => Promise<unknown>, ok: string) {
    setMsg(null);
    try {
      await fn();
      setMsg({ tone: "ok", text: ok });
      void acc.reload();
      void rem.reload();
      void report.reload();
    } catch (e) {
      setMsg({ tone: "bad", text: e instanceof ApiError ? `${e.code}: ${e.message}` : "request failed" });
    }
  }
  const open = (report.data?.findings ?? []).filter((f) => f.confirmation_class !== "refuted");

  return (
    <div className="space-y-4">
      <PageTitle
        title="Risk & remediation"
        subtitle="Owner-only decisions: risk acceptance, finding dispositions and fix verification. All are audited; none change findings or control results."
      />
      {msg && <Notice tone={msg.tone}>{msg.text}</Notice>}
      <Card title="Risk acceptances">
        {acc.data && acc.data.acceptances.length === 0 && <Empty>No risk acceptances.</Empty>}
        {acc.data && acc.data.acceptances.length > 0 && (
          <Table>
            <thead>
              <tr>
                <th>Id</th>
                <th>State</th>
                <th>Expires / review</th>
                <th>References</th>
                <th>Residual risk</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {acc.data.acceptances.map((a) => (
                <tr key={a.id}>
                  <td>
                    <Mono>{a.id}</Mono>
                    <span className="block text-xs text-muted-foreground">{cleanText(a.owner_identity, 80)}</span>
                  </td>
                  <td>
                    <Badge tone={tone(a.effective_state)}>{a.effective_state}</Badge>
                    {a.review_overdue && <Badge tone="warn">review overdue</Badge>}
                  </td>
                  <td className="text-xs">
                    {a.expires_at}
                    <span className="block">review by {a.review_by}</span>
                  </td>
                  <td className="text-xs">
                    <Mono>{cleanText(a.refs.join(", "), 400)}</Mono>
                  </td>
                  <td className="text-xs">{cleanText(a.residual_risk, 300)}</td>
                  <td>
                    {a.effective_state === "active" && (
                      <div className="space-y-1">
                        <Input
                          aria-label={`Note or reason for ${a.id}`}
                          value={notes[a.id] ?? ""}
                          onChange={(e) => setNotes({ ...notes, [a.id]: e.target.value })}
                        />
                        <div className="flex gap-1">
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() =>
                              void act(
                                () =>
                                  api(`/api/v1/risk-acceptances/${a.id}/review`, {
                                    method: "POST",
                                    body: { note: notes[a.id] ?? "" },
                                  }),
                                "Review recorded (the expiry is unchanged).",
                              )
                            }
                          >
                            Record review
                          </Button>
                          <Button
                            size="sm"
                            variant="destructive"
                            onClick={() =>
                              void act(
                                () =>
                                  api(`/api/v1/risk-acceptances/${a.id}/revoke`, {
                                    method: "POST",
                                    body: { reason: notes[a.id] ?? "" },
                                  }),
                                "Acceptance revoked.",
                              )
                            }
                          >
                            Revoke
                          </Button>
                        </div>
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
        {acc.data && (
          <p className="mt-2 text-xs text-muted-foreground">
            Release policy: acceptance allowed up to severity {acc.data.policy.risk_acceptance_max_severity}, at most{" "}
            {acc.data.policy.risk_acceptance_max_days} days. An acceptance binds to the exact target version; an
            accepted blocking item still prevents an unqualified GO.
          </p>
        )}
      </Card>
      <Card title="New decision for an assessment">
        <Field label="Assessment" htmlFor="g-asm">
          <Select
            id="g-asm"
            value={id}
            onChange={(e) => {
              window.location.search = `?id=${encodeURIComponent(e.target.value)}`;
            }}
          >
            <option value="">Select…</option>
            {(list.data?.assessments ?? []).map((a) => (
              <option key={a.id} value={a.id}>
                {a.id} · {cleanText(a.target ?? "", 60)} · {a.mode} · {a.state}
              </option>
            ))}
          </Select>
        </Field>
        {!valid ? (
          <Empty>Select an assessment.</Empty>
        ) : (
          <div className="mt-3 grid gap-4 xl:grid-cols-2 [&>*]:min-w-0">
            <div className="space-y-2" data-testid="accept-form">
              <p className="text-sm font-medium">Accept risk</p>
              <fieldset className="max-h-48 overflow-auto rounded border border-border p-2 text-xs">
                <legend className="text-xs">Findings (refuted findings cannot be accepted)</legend>
                {open.map((f) => (
                  <label key={f.ref} className="flex items-start gap-1">
                    <input
                      type="checkbox"
                      checked={refs.includes(f.ref)}
                      onChange={(e) => setRefs(e.target.checked ? [...refs, f.ref] : refs.filter((r) => r !== f.ref))}
                    />
                    <span>
                      <Badge>{f.severity}</Badge> {cleanText(f.title, 120)} <Mono>{f.ref}</Mono>
                    </span>
                  </label>
                ))}
              </fieldset>
              <Field label="Justification" htmlFor="g-just">
                <Textarea
                  id="g-just"
                  value={form.justification}
                  onChange={(e) => setForm({ ...form, justification: e.target.value })}
                />
              </Field>
              <Field label='Compensating controls (one per line; write "none" if there are none)' htmlFor="g-comp">
                <Textarea
                  id="g-comp"
                  value={form.compensating}
                  onChange={(e) => setForm({ ...form, compensating: e.target.value })}
                />
              </Field>
              <Field label="Residual risk" htmlFor="g-res">
                <Textarea
                  id="g-res"
                  value={form.residual}
                  onChange={(e) => setForm({ ...form, residual: e.target.value })}
                />
              </Field>
              <div className="grid grid-cols-2 gap-2">
                <Field label="Expires (UTC, e.g. 2027-03-01T00:00:00Z)" htmlFor="g-exp">
                  <Input
                    id="g-exp"
                    value={form.expires}
                    onChange={(e) => setForm({ ...form, expires: e.target.value })}
                  />
                </Field>
                <Field label="Review by (UTC)" htmlFor="g-rev">
                  <Input
                    id="g-rev"
                    value={form.review}
                    onChange={(e) => setForm({ ...form, review: e.target.value })}
                  />
                </Field>
              </div>
              <Field label='Type "ACCEPT" to confirm' htmlFor="g-confirm">
                <Input
                  id="g-confirm"
                  value={form.confirm}
                  onChange={(e) => setForm({ ...form, confirm: e.target.value })}
                />
              </Field>
              <Button
                disabled={form.confirm !== "ACCEPT" || refs.length === 0}
                onClick={() =>
                  void act(
                    () =>
                      api(`/api/v1/assessments/${id}/risk-acceptances`, {
                        method: "POST",
                        body: {
                          refs,
                          justification: form.justification,
                          compensating_controls: form.compensating
                            .split("\n")
                            .map((x) => x.trim())
                            .filter(Boolean),
                          residual_risk: form.residual,
                          expires_at: form.expires,
                          review_by: form.review,
                          confirm: form.confirm,
                        },
                      }),
                    "Risk acceptance recorded.",
                  )
                }
              >
                Accept risk
              </Button>
            </div>
            <div className="space-y-2" data-testid="disposition-form">
              <p className="text-sm font-medium">Finding disposition</p>
              <Field label="Finding" htmlFor="g-dref">
                <Select id="g-dref" value={disp.ref} onChange={(e) => setDisp({ ...disp, ref: e.target.value })}>
                  <option value="">Select…</option>
                  {open.map((f) => (
                    <option key={f.ref} value={f.ref}>
                      [{f.disposition}] {cleanText(f.title, 80)}
                    </option>
                  ))}
                </Select>
              </Field>
              <Field label="Disposition" htmlFor="g-dval">
                <Select
                  id="g-dval"
                  value={disp.disposition}
                  onChange={(e) => setDisp({ ...disp, disposition: e.target.value })}
                >
                  <option value="false_positive">false positive</option>
                  <option value="fix_claimed">fix claimed (verified only by re-assessment)</option>
                  <option value="reopened">reopen</option>
                </Select>
              </Field>
              <Field label="Reason" htmlFor="g-dreason">
                <Textarea
                  id="g-dreason"
                  value={disp.reason}
                  onChange={(e) => setDisp({ ...disp, reason: e.target.value })}
                />
              </Field>
              <Button
                disabled={!disp.ref}
                onClick={() =>
                  void act(
                    () => api(`/api/v1/assessments/${id}/findings/disposition`, { method: "POST", body: disp }),
                    "Disposition recorded.",
                  )
                }
              >
                Record disposition
              </Button>
            </div>
          </div>
        )}
      </Card>
      <Card title="Remediation tracking">
        {rem.data && rem.data.remediation.length === 0 && <Empty>No claimed fixes.</Empty>}
        {rem.data && rem.data.remediation.length > 0 && (
          <Table>
            <thead>
              <tr>
                <th>Finding</th>
                <th>State</th>
                <th>Verification history</th>
                <th>Verify with a later re-assessment</th>
              </tr>
            </thead>
            <tbody>
              {rem.data.remediation.map((r) => (
                <tr key={r.id}>
                  <td className="text-xs">
                    <Mono>{r.finding_ref}</Mono>
                    <span className="block">{cleanText(r.description, 200)}</span>
                  </td>
                  <td>
                    <Badge tone={tone(r.state)}>{r.state}</Badge>
                  </td>
                  <td className="text-xs">
                    {r.verifications.map((v) => (
                      <span key={v.created_at} className="block">
                        {v.result} · {v.assessment_id} · {cleanText(v.basis.reason, 200)}
                      </span>
                    ))}
                  </td>
                  <td>
                    <div className="flex gap-1">
                      <Input
                        aria-label={`Re-assessment for ${r.id}`}
                        placeholder="asm_…"
                        value={verifyWith[r.id] ?? ""}
                        onChange={(e) => setVerifyWith({ ...verifyWith, [r.id]: e.target.value })}
                      />
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() =>
                          void act(
                            () =>
                              api(`/api/v1/remediation/${r.id}/verify`, {
                                method: "POST",
                                body: { assessment: verifyWith[r.id] ?? "" },
                              }),
                            "Verification recorded.",
                          )
                        }
                      >
                        Verify
                      </Button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
        <p className="mt-2 text-xs text-muted-foreground">
          A fix is verified only when a later assessment of a changed target version ran the same deterministic check
          successfully without reproducing the finding, or runtime validation refuted it. A model no longer reporting a
          claim is never verification.
        </p>
      </Card>
    </div>
  );
}

export default function Page() {
  return (
    <Suspense fallback={<p className="text-sm text-muted-foreground">Loading…</p>}>
      <Governance />
    </Suspense>
  );
}
