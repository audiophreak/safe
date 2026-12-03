"use client";

import Link from "next/link";
import { useApi } from "@/lib/api";
import { bytes, duration } from "@/lib/format";
import { Badge, Card, Empty, Kv, Notice, Table } from "@/components/ui/core";
import { AssessmentLink, Measured, PageTitle, StateBadge } from "@/components/common";

type Dash = {
  service: { version: string; uptime_seconds: number | null; port: number; database: string };
  storage: { evidence_dir: string; free_bytes: number | null; total_bytes: number | null };
  system: { load_average: number[] | null; cpu_count: number | null; memory_total_bytes: number | null };
  assessments: { active: Row[]; recent: Row[] };
  approvals_pending: number;
  tools: { tool_id: string; version: string; available: boolean; reason: string }[];
  runtime_tools: { tool: string; version: string; available: boolean; reason: string }[];
  providers: { provider: string; enabled: boolean; available: boolean; billing_class: string; reason: string }[];
  metered_authorization_usd: string;
  runtime: {
    docker: { available: boolean; server?: string; memory_bytes?: number; cpus?: number; reason?: string };
    native_vm: { available: boolean; blockers: string[] };
  };
  environments: { id: string; state: string; session_id: string }[];
};
type Row = {
  id: string;
  state: string;
  depth: string;
  mode: string;
  target: string;
  created_at: string;
  finished_at: string | null;
};

export default function Dashboard() {
  const { data, error } = useApi<Dash>("/api/v1/dashboard", 5000);
  if (error) return <Notice tone="bad">Dashboard unavailable: {error.message}</Notice>;
  if (!data) return <p className="text-sm text-muted-foreground">Loading…</p>;
  return (
    <div className="space-y-4">
      <PageTitle
        title="Dashboard"
        subtitle="Local SAFE service on 127.0.0.1 — values are labelled measured, reported or unavailable"
      />
      <div className="grid gap-4 md:grid-cols-2 2xl:grid-cols-4">
        <Card title="Service">
          <Kv k="Version" v={data.service.version} />
          <Kv k="Port" v={data.service.port} />
          <Kv
            k="Uptime"
            v={
              data.service.uptime_seconds === null ? (
                <Measured value="—" source="unavailable" />
              ) : (
                <Measured value={duration(data.service.uptime_seconds)} source="measured" />
              )
            }
          />
          <Kv
            k="Database"
            v={<Badge tone={data.service.database === "ok" ? "ok" : "bad"}>{data.service.database}</Badge>}
          />
        </Card>
        <Card title="Resources">
          <Kv
            k="Evidence free"
            v={
              <Measured
                value={bytes(data.storage.free_bytes)}
                source={data.storage.free_bytes === null ? "unavailable" : "measured"}
              />
            }
          />
          <Kv
            k="Load average"
            v={
              data.system.load_average ? (
                <Measured value={data.system.load_average.map((x) => x.toFixed(2)).join(" / ")} source="measured" />
              ) : (
                <Measured value="—" source="unavailable" />
              )
            }
          />
          <Kv k="CPUs" v={data.system.cpu_count ?? "unavailable"} />
          <Kv
            k="Memory"
            v={
              <Measured
                value={bytes(data.system.memory_total_bytes)}
                source={data.system.memory_total_bytes ? "measured" : "unavailable"}
              />
            }
          />
        </Card>
        <Card title="Execution environment">
          <Kv
            k="Docker"
            v={
              data.runtime.docker.available ? (
                <Badge tone="ok">{data.runtime.docker.server}</Badge>
              ) : (
                <Badge tone="bad">unavailable</Badge>
              )
            }
          />
          <Kv
            k="Docker VM"
            v={
              data.runtime.docker.available
                ? `${bytes(data.runtime.docker.memory_bytes)} · ${data.runtime.docker.cpus} CPUs`
                : data.runtime.docker.reason
            }
          />
          <Kv k="Active environments" v={data.environments.length} />
          <Kv k="macOS VM (I3)" v={<Badge tone="muted">not available</Badge>} />
        </Card>
        <Card
          title="Approvals"
          actions={
            <Link className="text-xs text-primary" href="/approvals">
              Open queue
            </Link>
          }
        >
          <p className="text-3xl font-semibold">{data.approvals_pending}</p>
          <p className="text-xs text-muted-foreground">pending owner decisions</p>
        </Card>
      </div>
      <div className="grid gap-4 xl:grid-cols-2">
        <Card title="Active assessments">
          {data.assessments.active.length === 0 ? (
            <Empty>No active assessments.</Empty>
          ) : (
            <Rows rows={data.assessments.active} />
          )}
        </Card>
        <Card title="Recent outcomes">
          {data.assessments.recent.length === 0 ? (
            <Empty>No finished assessments yet.</Empty>
          ) : (
            <Rows rows={data.assessments.recent} />
          )}
        </Card>
      </div>
      <div className="grid gap-4 xl:grid-cols-3">
        <Card title="Scanners">
          <Table>
            <thead>
              <tr>
                <th>Tool</th>
                <th>Version</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {data.tools.map((t) => (
                <tr key={t.tool_id}>
                  <td>{t.tool_id}</td>
                  <td>{t.version}</td>
                  <td>
                    <Badge tone={t.available ? "ok" : "muted"}>{t.available ? "verified" : "missing"}</Badge>
                  </td>
                </tr>
              ))}
              {data.runtime_tools.map((t) => (
                <tr key={t.tool}>
                  <td>{t.tool}</td>
                  <td>{t.version}</td>
                  <td>
                    <Badge tone={t.available ? "ok" : "muted"} title={t.reason}>
                      {t.available ? "verified" : "missing"}
                    </Badge>
                  </td>
                </tr>
              ))}
            </tbody>
          </Table>
        </Card>
        <Card title="AI providers">
          <Table>
            <thead>
              <tr>
                <th>Provider</th>
                <th>Enabled</th>
                <th>Billing</th>
              </tr>
            </thead>
            <tbody>
              {data.providers.map((p) => (
                <tr key={p.provider}>
                  <td>{p.provider}</td>
                  <td>
                    <Badge tone={p.enabled ? "ok" : "muted"}>{p.enabled ? "enabled" : "disabled"}</Badge>
                  </td>
                  <td>{p.billing_class}</td>
                </tr>
              ))}
            </tbody>
          </Table>
          <p className="mt-2 text-xs text-muted-foreground">
            Real inference disabled · additional metered spending USD {data.metered_authorization_usd} (SAFE estimate,
            not provider-enforced)
          </p>
        </Card>
        <Card title="Native macOS VM">
          <Notice tone="muted">
            Native macOS runtime testing and exploit validation need a disposable macOS VM (I3) and stay unavailable.
          </Notice>
          <ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-muted-foreground">
            {data.runtime.native_vm.blockers.map((b) => (
              <li key={b}>{b}</li>
            ))}
          </ul>
        </Card>
      </div>
    </div>
  );
}

function Rows({ rows }: { rows: Row[] }) {
  return (
    <Table>
      <thead>
        <tr>
          <th>Assessment</th>
          <th>Target</th>
          <th>Mode</th>
          <th>Depth</th>
          <th>State</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((r) => (
          <tr key={r.id}>
            <td>
              <AssessmentLink id={r.id} />
            </td>
            <td>{r.target}</td>
            <td>{r.mode}</td>
            <td>{r.depth}</td>
            <td>
              <StateBadge state={r.state} />
            </td>
          </tr>
        ))}
      </tbody>
    </Table>
  );
}
