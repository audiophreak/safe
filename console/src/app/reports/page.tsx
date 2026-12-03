"use client";

import { useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";
import { api, ApiError, useApi } from "@/lib/api";
import { cleanText } from "@/lib/format";
import { Badge, Button, Card, Empty, Field, Input, Kv, Mono, Notice, Select, Table } from "@/components/ui/core";
import { PageTitle } from "@/components/common";

type Reason = { level: string; code: string; message: string; refs: string[] };
type Gate = {
  gate: {
    decision: string;
    policy_id: string;
    policy_version: string;
    policy_sha256: string;
    inputs_sha256: string;
    evaluated_at: string;
    reasons: Reason[];
    accepted_refs: string[];
    statement: string;
  };
  recorded: { id: string; decision: string; actor: string; created_at: string }[];
};
type Report = {
  executive_summary: { release_decision: string; headline: string; findings_by_class: Record<string, number> };
  verification_coverage: {
    catalogs: {
      catalog_id: string;
      version?: string;
      synthetic?: boolean;
      summary?: { verified: Frac; assessed: Frac; not_tested: Frac; denominator_definition: string };
      error?: string;
    }[];
  };
  limitations: string[];
  reproducibility: Record<string, unknown>;
  audit: { chain_head_sha256: string; chain_entries: number; chain_ok: boolean };
};
type Frac = { numerator: number; denominator: number; percent: string };
type Exports = {
  exports: { id: string; profile: string; created_at: string; files: string[]; manifest_sha256: string }[];
};
type Verify = {
  ok: boolean;
  checked: { evidence: number; exports: number };
  problems: string[];
  audit_chain: { entries: number };
};
type AssessmentList = {
  assessments: { id: string; state: string; target_name?: string; target?: string; mode: string }[];
};

const FORMATS = [
  { id: "html", label: "HTML" },
  { id: "md", label: "Markdown" },
  { id: "json", label: "JSON" },
  { id: "sarif", label: "SARIF 2.1.0" },
  { id: "csv", label: "CSV (findings)" },
];
const CLASS_LABEL: Record<string, string> = {
  runtime_confirmed: "Runtime-confirmed",
  source_confirmed: "Source-confirmed",
  source_supported: "Source-supported",
  model_corroborated: "Model-corroborated (not verification)",
  suspected: "Suspected",
  refuted: "Refuted",
};

function decisionTone(d: string): "ok" | "warn" | "bad" | "muted" {
  if (d === "GO") return "ok";
  if (d === "CONDITIONAL GO") return "warn";
  if (d === "NO-GO" || d === "INSUFFICIENT EVIDENCE") return "bad";
  return "muted";
}

function Reports() {
  const id = useSearchParams().get("id") ?? "";
  const list = useApi<AssessmentList>("/api/v1/assessments");
  const valid = /^asm_[A-Za-z0-9]{6,64}$/.test(id);
  const gate = useApi<Gate>(valid ? `/api/v1/assessments/${id}/gate` : null);
  const report = useApi<Report>(valid ? `/api/v1/assessments/${id}/report` : null);
  const exports = useApi<Exports>(valid ? `/api/v1/assessments/${id}/exports` : null);
  const [profile, setProfile] = useState<"private" | "shareable">("private");
  const [confirm, setConfirm] = useState("");
  const [verify, setVerify] = useState<Verify | null>(null);
  const [msg, setMsg] = useState<{ tone: "ok" | "bad"; text: string } | null>(null);

  async function act(fn: () => Promise<unknown>, ok: string) {
    setMsg(null);
    try {
      await fn();
      setMsg({ tone: "ok", text: ok });
      void gate.reload();
      void exports.reload();
    } catch (e) {
      setMsg({ tone: "bad", text: e instanceof ApiError ? `${e.code}: ${e.message}` : "request failed" });
    }
  }

  return (
    <div className="space-y-4">
      <PageTitle
        title="Reports & release"
        subtitle="Release decision under the versioned policy, verification coverage, exports and integrity."
      />
      <Card title="Assessment">
        <Field label="Assessment" htmlFor="r-asm">
          <Select
            id="r-asm"
            value={id}
            onChange={(e) => {
              window.location.search = `?id=${encodeURIComponent(e.target.value)}`;
            }}
          >
            <option value="">Select…</option>
            {(list.data?.assessments ?? []).map((a) => (
              <option key={a.id} value={a.id}>
                {a.id} · {cleanText(a.target_name ?? a.target ?? "", 60)} · {a.mode} · {a.state}
              </option>
            ))}
          </Select>
        </Field>
      </Card>
      {!valid ? (
        <Empty>Select an assessment to see its release decision and reports.</Empty>
      ) : (
        <>
          {msg && <Notice tone={msg.tone}>{msg.text}</Notice>}
          <Card title="Release decision">
            {gate.error && <Notice tone="bad">{gate.error.message}</Notice>}
            {gate.data && (
              <div className="space-y-2" data-testid="gate">
                <p className="text-lg font-semibold">
                  <Badge tone={decisionTone(gate.data.gate.decision)}>{gate.data.gate.decision}</Badge>{" "}
                  <span className="text-sm font-normal text-muted-foreground">
                    policy {gate.data.gate.policy_id} {gate.data.gate.policy_version} ·{" "}
                    <Mono>{gate.data.gate.policy_sha256.slice(0, 16)}</Mono>
                  </span>
                </p>
                <Table>
                  <thead>
                    <tr>
                      <th>Level</th>
                      <th>Reason</th>
                      <th>References</th>
                    </tr>
                  </thead>
                  <tbody>
                    {gate.data.gate.reasons.map((r) => (
                      <tr key={r.code}>
                        <td>
                          <Badge tone={decisionTone(r.level)}>{r.level}</Badge>
                        </td>
                        <td>{cleanText(r.message, 400)}</td>
                        <td className="text-xs">
                          <Mono>{cleanText(r.refs.join(", "), 600)}</Mono>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </Table>
                <p className="text-xs text-muted-foreground">{gate.data.gate.statement}</p>
                <div className="flex flex-wrap items-end gap-2">
                  <Field
                    label={`Type "RECORD ${gate.data.gate.decision}" to record it as your decision`}
                    htmlFor="r-confirm"
                  >
                    <Input id="r-confirm" value={confirm} onChange={(e) => setConfirm(e.target.value)} />
                  </Field>
                  <Button
                    disabled={confirm !== `RECORD ${gate.data.gate.decision}`}
                    onClick={() =>
                      void act(
                        () => api(`/api/v1/assessments/${id}/gate/decisions`, { method: "POST", body: { confirm } }),
                        "Decision recorded in the audit chain.",
                      )
                    }
                  >
                    Record decision
                  </Button>
                </div>
                {gate.data.recorded.length > 0 && (
                  <div className="text-xs">
                    {gate.data.recorded.map((d) => (
                      <Kv key={d.id} k={d.created_at} v={`${d.decision} · ${d.actor}`} />
                    ))}
                  </div>
                )}
              </div>
            )}
          </Card>
          {report.data && (
            <div className="grid gap-4 xl:grid-cols-2">
              <Card title="Findings by evidence class">
                <p className="mb-2 text-sm">{cleanText(report.data.executive_summary.headline, 400)}</p>
                {Object.entries(report.data.executive_summary.findings_by_class).map(([c, n]) => (
                  <Kv key={c} k={CLASS_LABEL[c] ?? c} v={String(n)} />
                ))}
              </Card>
              <Card title="Verification coverage (explicit denominators)">
                {report.data.verification_coverage.catalogs.length === 0 && <Empty>No catalog pinned.</Empty>}
                {report.data.verification_coverage.catalogs.map((m) => (
                  <Kv
                    key={m.catalog_id}
                    k={`${m.catalog_id} ${m.version ?? ""}${m.synthetic ? " (synthetic)" : ""}`}
                    v={
                      m.summary
                        ? `verified ${m.summary.verified.numerator}/${m.summary.verified.denominator} · not tested ${m.summary.not_tested.numerator}/${m.summary.not_tested.denominator}`
                        : `unavailable: ${cleanText(m.error, 200)}`
                    }
                  />
                ))}
              </Card>
            </div>
          )}
          <Card title="Download or save reports">
            <div className="flex flex-wrap items-end gap-3">
              <Field label="Profile" htmlFor="r-profile">
                <Select
                  id="r-profile"
                  value={profile}
                  onChange={(e) => setProfile(e.target.value as "private" | "shareable")}
                >
                  <option value="private">private (full detail; keep local)</option>
                  <option value="shareable">shareable (pseudonymised, redacted)</option>
                </Select>
              </Field>
              {FORMATS.map((f) => (
                <a
                  key={f.id}
                  className="text-sm underline"
                  href={`/api/v1/assessments/${id}/report/${f.id}?profile=${profile}`}
                  download
                >
                  {f.label}
                </a>
              ))}
              <Button
                variant="outline"
                onClick={() =>
                  void act(
                    () => api(`/api/v1/assessments/${id}/exports`, { method: "POST", body: { profile } }),
                    "Export saved in the assessment's private evidence directory (never uploaded).",
                  )
                }
              >
                Save export with manifest
              </Button>
              <Button
                variant="outline"
                onClick={() =>
                  void api<Verify>(`/api/v1/assessments/${id}/verify`)
                    .then(setVerify)
                    .catch(() => setMsg({ tone: "bad", text: "verification request failed" }))
                }
              >
                Verify integrity
              </Button>
            </div>
            <p className="mt-2 text-xs text-muted-foreground">
              Downloads are generated on request and are not stored. Saved exports are recorded with SHA-256 hashes in
              the governance audit chain. SAFE never uploads reports. PDF is not produced.
            </p>
            {verify && (
              <Notice tone={verify.ok ? "ok" : "bad"}>
                {verify.ok ? "VERIFIED" : "TAMPERING OR CORRUPTION DETECTED"}: evidence files {verify.checked.evidence},
                exports {verify.checked.exports}, audit entries {verify.audit_chain.entries}
                {verify.problems.map((p) => (
                  <span key={p} className="block">
                    {cleanText(p, 300)}
                  </span>
                ))}
              </Notice>
            )}
            {(exports.data?.exports.length ?? 0) > 0 && (
              <Table>
                <thead>
                  <tr>
                    <th>Export</th>
                    <th>Profile</th>
                    <th>Files</th>
                    <th>Manifest SHA-256</th>
                  </tr>
                </thead>
                <tbody>
                  {exports.data?.exports.map((x) => (
                    <tr key={x.id}>
                      <td>{x.created_at}</td>
                      <td>{x.profile}</td>
                      <td>{x.files.join(", ")}</td>
                      <td>
                        <Mono>{x.manifest_sha256.slice(0, 16)}</Mono>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )}
          </Card>
          {report.data && (
            <Card title="Limitations and reproducibility">
              <ul className="list-disc space-y-1 pl-5 text-sm">
                {report.data.limitations.map((l, i) => (
                  <li key={i}>{cleanText(l, 600)}</li>
                ))}
              </ul>
              <div className="mt-2 text-xs">
                <Kv
                  k="Audit chain"
                  v={`${report.data.audit.chain_entries} entries · ${report.data.audit.chain_ok ? "intact" : "BROKEN"}`}
                />
                <Kv k="Chain head" v={<Mono>{report.data.audit.chain_head_sha256.slice(0, 24)}</Mono>} />
              </div>
            </Card>
          )}
        </>
      )}
    </div>
  );
}

export default function Page() {
  return (
    <Suspense fallback={<p className="text-sm text-muted-foreground">Loading…</p>}>
      <Reports />
    </Suspense>
  );
}
