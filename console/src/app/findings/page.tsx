"use client";

import { useSearchParams } from "next/navigation";
import { Suspense, useMemo, useState } from "react";
import { useApi } from "@/lib/api";
import { cleanText } from "@/lib/format";
import { filterFindings, sortFindings, type UnifiedFinding } from "@/lib/findings";
import { Badge, Card, Empty, Field, Input, Kv, Mono, Notice, Select, Table } from "@/components/ui/core";
import { AssessmentLink, PageTitle, SimulatedTag } from "@/components/common";

type Unified = {
  assessment_id: string;
  mode: string;
  simulated: boolean;
  security_verdict: string;
  scanner_runs: {
    adapter_id: string;
    tool_id: string | null;
    tool_version: string | null;
    outcome: string;
    reason: string | null;
  }[];
  dynamic_sessions: { id: string; state: string; selected_policy: string }[];
  findings: UnifiedFinding[];
  note: string;
};
type Evidence = {
  id: string;
  kind: string;
  sha256: string;
  size_bytes: number;
  sensitivity: string;
  simulated: boolean;
  created_at: string;
  truncated: boolean;
  content: unknown;
};
type Row = { id: string; target: string; mode: string; state: string };
type Coverage = { matrix?: { rows?: { requirement_id: string; state: string; title?: string }[] } } & Record<
  string,
  unknown
>;

const SEVERITIES = ["critical", "high", "medium", "low", "info"];

function Findings() {
  const sp = useSearchParams();
  const list = useApi<{ assessments: Row[] }>("/api/v1/assessments");
  const [assessment, setAssessment] = useState(sp.get("assessment") ?? "");
  const [evidenceId, setEvidenceId] = useState<string | null>(sp.get("evidence"));
  const [q, setQ] = useState("");
  const [source, setSource] = useState("");
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [sort, setSort] = useState<"severity" | "source" | "status" | "title">("severity");
  const [catalog, setCatalog] = useState("");
  const data = useApi<Unified>(
    assessment ? `/api/v1/assessments/${encodeURIComponent(assessment)}/findings/unified` : null,
    0,
  );
  const ev = useApi<Evidence>(
    assessment && evidenceId
      ? `/api/v1/assessments/${encodeURIComponent(assessment)}/evidence/${encodeURIComponent(evidenceId)}`
      : null,
    0,
  );
  const standards = useApi<{ imported: { catalog_id: string }[] }>("/api/v1/standards");
  const cov = useApi<Coverage>(
    assessment && catalog
      ? `/api/v1/assessments/${encodeURIComponent(assessment)}/coverage?catalog=${encodeURIComponent(catalog)}`
      : null,
    0,
  );
  const shown = useMemo(
    () => sortFindings(filterFindings(data.data?.findings ?? [], { q, source, severity, status }), sort),
    [data.data, q, source, severity, status, sort],
  );
  const statuses = useMemo(
    () => Array.from(new Set((data.data?.findings ?? []).map((f) => f.status))).sort(),
    [data.data],
  );
  return (
    <div className="space-y-4">
      <PageTitle
        title="Findings and evidence"
        subtitle="Static, AI and runtime findings with their evidence levels. No verdicts before M7."
      />
      <Card>
        <div className="grid gap-3 md:grid-cols-[minmax(14rem,1fr)_2fr]">
          <Field label="Assessment" htmlFor="f-asm">
            <Select
              id="f-asm"
              value={assessment}
              onChange={(e) => {
                setAssessment(e.target.value);
                setEvidenceId(null);
              }}
            >
              <option value="">Select…</option>
              {(list.data?.assessments ?? []).map((a) => (
                <option key={a.id} value={a.id}>
                  {a.id} · {a.target} · {a.mode}
                </option>
              ))}
            </Select>
          </Field>
          <div className="grid grid-cols-2 gap-2 md:grid-cols-5">
            <Field label="Search" htmlFor="f-q">
              <Input id="f-q" value={q} onChange={(e) => setQ(e.target.value)} placeholder="title, location, CWE" />
            </Field>
            <Field label="Source" htmlFor="f-src">
              <Select id="f-src" value={source} onChange={(e) => setSource(e.target.value)}>
                <option value="">all</option>
                <option value="static">static</option>
                <option value="ai">AI</option>
                <option value="runtime">runtime</option>
              </Select>
            </Field>
            <Field label="Severity" htmlFor="f-sev">
              <Select id="f-sev" value={severity} onChange={(e) => setSeverity(e.target.value)}>
                <option value="">all</option>
                {SEVERITIES.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </Select>
            </Field>
            <Field label="Status" htmlFor="f-st">
              <Select id="f-st" value={status} onChange={(e) => setStatus(e.target.value)}>
                <option value="">all</option>
                {statuses.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </Select>
            </Field>
            <Field label="Sort" htmlFor="f-sort">
              <Select id="f-sort" value={sort} onChange={(e) => setSort(e.target.value as typeof sort)}>
                <option value="severity">severity</option>
                <option value="source">source</option>
                <option value="status">status</option>
                <option value="title">title</option>
              </Select>
            </Field>
          </div>
        </div>
      </Card>
      {!assessment ? (
        <Card>
          <Empty>Select an assessment.</Empty>
        </Card>
      ) : data.error ? (
        <Notice tone="bad">{data.error.message}</Notice>
      ) : !data.data ? (
        <p className="text-sm text-muted-foreground">Loading…</p>
      ) : (
        <>
          <div className="flex flex-wrap items-center gap-2 text-sm">
            <AssessmentLink id={data.data.assessment_id} /> <Badge>{data.data.mode}</Badge>{" "}
            <SimulatedTag simulated={data.data.simulated} />
            <Badge tone="muted">verdict {data.data.security_verdict}</Badge>
            <span className="text-muted-foreground">
              {shown.length} of {data.data.findings.length} findings
            </span>
          </div>
          {data.data.simulated && (
            <Notice tone="warn">Simulated assessment: these findings are synthetic and never security results.</Notice>
          )}
          <Card title="Findings">
            {shown.length === 0 ? (
              <Empty>No findings match.</Empty>
            ) : (
              <Table>
                <thead>
                  <tr>
                    <th>Source</th>
                    <th>Title</th>
                    <th>Severity</th>
                    <th>Status</th>
                    <th>CWE / CVE / CVSS</th>
                    <th>Location</th>
                    <th>Evidence basis</th>
                    <th>Production</th>
                  </tr>
                </thead>
                <tbody>
                  {shown.map((f) => (
                    <tr key={`${f.source}-${f.session ?? ""}-${f.id}`}>
                      <td>
                        <Badge tone={f.source === "runtime" ? "info" : f.source === "ai" ? "warn" : "muted"}>
                          {f.source}
                        </Badge>{" "}
                        <SimulatedTag simulated={f.simulated} />
                      </td>
                      <td className="max-w-sm">
                        {cleanText(f.title, 300)}
                        <div className="text-xs text-muted-foreground">{cleanText(f.discipline, 80)}</div>
                      </td>
                      <td>{f.severity ?? "—"}</td>
                      <td>
                        <Badge
                          tone={
                            f.status === "runtime_confirmed"
                              ? "bad"
                              : f.status === "suspected" || f.status === "ai_suspected"
                                ? "warn"
                                : "muted"
                          }
                        >
                          {f.status}
                        </Badge>
                        {f.category ? (
                          <div className="text-xs text-muted-foreground">
                            {cleanText(f.category.replaceAll("_", " "), 60)}
                          </div>
                        ) : null}
                        {f.confidence ? (
                          <div className="text-xs text-muted-foreground">confidence {f.confidence}</div>
                        ) : null}
                      </td>
                      <td className="text-xs">
                        {[...(f.cwe ?? []), ...(f.cve ?? [])].map((c) => cleanText(c, 40)).join(", ") || "—"}
                        {f.cvss ? <div>CVSS {cleanText(f.cvss, 80)}</div> : null}
                      </td>
                      <td>
                        <Mono>{cleanText(f.location, 200) || "—"}</Mono>
                      </td>
                      <td className="text-xs">
                        {Object.entries(f.basis ?? {}).map(([k, v]) => (
                          <div key={k}>
                            {k.replaceAll("_", " ")}: {cleanText(v, 120)}
                          </div>
                        ))}
                        <div className="mt-1 flex flex-wrap gap-1">
                          {(f.evidence ?? [])
                            .filter((e) => /^evd_[0-9a-f]{20}$/.test(e))
                            .slice(0, 6)
                            .map((e) => (
                              <button
                                key={e}
                                type="button"
                                className="text-primary underline-offset-2 hover:underline"
                                onClick={() => setEvidenceId(e)}
                              >
                                <Mono>{e}</Mono>
                              </button>
                            ))}
                        </div>
                      </td>
                      <td className="text-xs">{cleanText(f.production_applicability, 80) || "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )}
          </Card>
          {evidenceId && (
            <Card
              title={
                <span>
                  Evidence <Mono>{evidenceId}</Mono>
                </span>
              }
              actions={
                <button type="button" className="text-xs text-primary" onClick={() => setEvidenceId(null)}>
                  Close
                </button>
              }
            >
              {ev.error ? (
                <Notice tone="bad">{ev.error.message}</Notice>
              ) : !ev.data ? (
                <p className="text-sm text-muted-foreground">Loading…</p>
              ) : (
                <>
                  <div className="grid gap-x-6 md:grid-cols-2">
                    <Kv k="Kind" v={ev.data.kind} />
                    <Kv k="SHA-256" v={<Mono>{ev.data.sha256}</Mono>} />
                    <Kv k="Size" v={`${ev.data.size_bytes} bytes${ev.data.truncated ? " (truncated view)" : ""}`} />
                    <Kv k="Sensitivity" v={ev.data.sensitivity} />
                    <Kv k="Simulated" v={ev.data.simulated ? <SimulatedTag simulated /> : "no"} />
                    <Kv k="Recorded" v={ev.data.created_at} />
                  </div>
                  <pre className="mt-3 max-h-[32rem] overflow-auto rounded-lg bg-muted p-3 text-xs whitespace-pre-wrap break-all">
                    {cleanText(ev.data.content, 200000)}
                  </pre>
                </>
              )}
            </Card>
          )}
          <div className="grid gap-4 lg:grid-cols-2">
            <Card title="Coverage and incomplete capabilities">
              <Table>
                <thead>
                  <tr>
                    <th>Scanner</th>
                    <th>Tool</th>
                    <th>Outcome</th>
                  </tr>
                </thead>
                <tbody>
                  {data.data.scanner_runs.map((r, i) => (
                    <tr key={`${r.adapter_id}-${i}`}>
                      <td>{r.adapter_id}</td>
                      <td>
                        {r.tool_id ?? "—"} {r.tool_version ?? ""}
                      </td>
                      <td>
                        <Badge tone={r.outcome === "completed" ? "ok" : "warn"}>{r.outcome}</Badge>
                        <div className="text-xs text-muted-foreground">{cleanText(r.reason, 200)}</div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </Table>
              {data.data.scanner_runs.length === 0 && <Empty>No scanner runs (simulated or not started).</Empty>}
            </Card>
            <Card title="Standards coverage">
              <Field label="Catalog" htmlFor="f-cat">
                <Select id="f-cat" value={catalog} onChange={(e) => setCatalog(e.target.value)}>
                  <option value="">Select an imported catalog…</option>
                  {(standards.data?.imported ?? []).map((c) => (
                    <option key={c.catalog_id} value={c.catalog_id}>
                      {c.catalog_id}
                    </option>
                  ))}
                </Select>
              </Field>
              {catalog &&
                (cov.error ? (
                  <Notice tone="bad">{cov.error.message}</Notice>
                ) : !cov.data ? (
                  <p className="text-sm text-muted-foreground">Loading…</p>
                ) : (
                  <pre className="mt-2 max-h-80 overflow-auto rounded-lg bg-muted p-2 text-xs whitespace-pre-wrap break-all">
                    {cleanText(cov.data, 20000)}
                  </pre>
                ))}
              {(standards.data?.imported ?? []).length === 0 && (
                <p className="mt-2 text-xs text-muted-foreground">No catalogs imported (owner action on the CLI).</p>
              )}
            </Card>
          </div>
          <p className="text-xs text-muted-foreground">{data.data.note}</p>
        </>
      )}
    </div>
  );
}

export default function Page() {
  return (
    <Suspense fallback={<p className="text-sm text-muted-foreground">Loading…</p>}>
      <Findings />
    </Suspense>
  );
}
