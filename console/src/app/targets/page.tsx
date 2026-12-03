"use client";

import { useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";
import { useApi } from "@/lib/api";
import { bytes, cleanText } from "@/lib/format";
import { Badge, Card, Empty, Kv, Mono, Notice, Table } from "@/components/ui/core";
import { AssessmentLink, PageTitle, StateBadge } from "@/components/common";

type Target = {
  id: string;
  name: string;
  kind: string;
  path: string;
  ai_allowed: boolean;
  registered_at: string;
  identity_sha256: string | null;
};
type Env = {
  id: string;
  session_id: string;
  assessment_id: string;
  environment_class: string;
  isolation: string;
  state: string;
  state_reason: string | null;
  created_at: string;
  last_verified_at: string | null;
};
type Runtime = {
  docker: {
    available: boolean;
    server?: string;
    os?: string;
    architecture?: string;
    memory_bytes?: number;
    cpus?: number;
    reason?: string;
  };
  base_images: {
    key: string;
    ref: string;
    present: boolean;
    version: string;
    platform: string | null;
    reason: string;
  }[];
  tools: {
    tool: string;
    title: string;
    version: string;
    available: boolean;
    reason: string;
    image_bytes: number | null;
    licence: string;
  }[];
  playwright: { available: boolean; detail: string };
  isolation: Record<string, string>;
  native_vm: {
    available: boolean;
    blockers: string[];
    detail: { requirements?: Record<string, unknown>; virtualization_framework?: boolean };
  };
  environments: Env[];
};
type EnvDetail = {
  id: string;
  state: string;
  state_reason: string | null;
  environment_class: string;
  isolation: string;
  isolation_report: {
    result?: string;
    failures?: string[];
    static?: Record<string, { name: string; ok: boolean; detail: string }[]>;
    probe?: { checks: { name: string; ok: boolean; detail: string }[] };
    relay_probe?: { name: string; ok: boolean; detail: string }[];
    reachability?: string;
  };
  replica: {
    snapshot_commit?: string;
    image_digests?: Record<string, string>;
    platform?: string;
    transport?: {
      scheme: string;
      logical_origin: string;
      tls: { mode: string; server_name: string; leaf_sha256: string | null; trust: string } | null;
    };
    comparison?: {
      dimensions?: {
        dimension: string;
        status: string;
        replica?: unknown;
        production?: unknown;
        limitation?: string | null;
      }[];
    };
    limitations?: string[];
    substitutions?: Record<string, string>;
  };
  baseline: { fingerprint_sha256?: string; resets?: unknown[] };
  inventory: {
    kind: string;
    name: string;
    docker_id: string | null;
    recorded_at: string;
    created_at: string | null;
    destroyed_at: string | null;
    verified_absent: number;
  }[];
  identity_checks: { action_id: string | null; result: string; detail: string; created_at: string }[];
};

function Checks({
  title,
  checks,
}: {
  title: string;
  checks: { name: string; ok: boolean; detail: string }[] | undefined;
}) {
  if (!checks?.length) return null;
  return (
    <div>
      <h4 className="mt-2 text-xs font-semibold text-muted-foreground">{title}</h4>
      <div className="flex flex-wrap gap-1">
        {checks.map((c) => (
          <Badge key={c.name} tone={c.ok ? "ok" : "bad"} title={c.detail}>
            {c.name}
          </Badge>
        ))}
      </div>
    </div>
  );
}

function Targets() {
  const sp = useSearchParams();
  const [envId, setEnvId] = useState<string | null>(sp.get("env"));
  const targets = useApi<{ targets: Target[] }>("/api/v1/targets");
  const rt = useApi<Runtime>("/api/v1/runtime", 10000);
  const env = useApi<EnvDetail>(envId ? `/api/v1/runtime/environments/${encodeURIComponent(envId)}` : null, 5000);
  return (
    <div className="space-y-4">
      <PageTitle
        title="Targets and isolation"
        subtitle="Registered targets, runtime environments, isolation evidence and cleanup state"
      />
      <Card title="Registered targets">
        {!targets.data ? (
          <p className="text-sm text-muted-foreground">Loading…</p>
        ) : targets.data.targets.length === 0 ? (
          <Empty>No targets registered.</Empty>
        ) : (
          <Table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Kind</th>
                <th>Location</th>
                <th>Identity</th>
                <th>AI disclosure</th>
                <th>Registered</th>
              </tr>
            </thead>
            <tbody>
              {targets.data.targets.map((t) => (
                <tr key={t.id}>
                  <td>{t.name}</td>
                  <td>{t.kind}</td>
                  <td>
                    <Mono>{cleanText(t.path, 200)}</Mono>
                  </td>
                  <td>
                    <Mono>{(t.identity_sha256 ?? "—").slice(0, 16)}</Mono>
                  </td>
                  <td>{t.ai_allowed ? <Badge tone="warn">allowed</Badge> : <Badge>no</Badge>}</td>
                  <td className="text-xs">{t.registered_at}</td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Card>
      {rt.error && <Notice tone="bad">{rt.error.message}</Notice>}
      {rt.data && (
        <div className="grid gap-4 lg:grid-cols-3">
          <Card title="Container runtime">
            <Kv
              k="Docker"
              v={
                rt.data.docker.available ? (
                  <Badge tone="ok">{rt.data.docker.server}</Badge>
                ) : (
                  <Badge tone="bad">unavailable</Badge>
                )
              }
            />
            {rt.data.docker.available ? (
              <>
                <Kv k="VM" v={`${rt.data.docker.os ?? ""} ${rt.data.docker.architecture ?? ""}`} />
                <Kv
                  k="Resources"
                  v={`${bytes(rt.data.docker.memory_bytes)} · ${rt.data.docker.cpus} CPUs (measured)`}
                />
              </>
            ) : (
              <Kv k="Reason" v={cleanText(rt.data.docker.reason, 200)} />
            )}
            {Object.entries(rt.data.isolation).map(([k, v]) => (
              <Kv key={k} k={k} v={<span className="text-xs">{v}</span>} />
            ))}
            <h4 className="mt-2 text-xs font-semibold text-muted-foreground">Pinned base images</h4>
            {rt.data.base_images.map((b) => (
              <div key={b.key} className="text-xs">
                <Badge tone={b.present ? "ok" : "bad"}>{b.present ? "present" : "missing"}</Badge> {b.key} {b.version}{" "}
                <Mono>{b.ref.split("@")[1]?.slice(0, 19) ?? ""}</Mono>
              </div>
            ))}
          </Card>
          <Card title="Runtime tools">
            {rt.data.tools.map((t) => (
              <div key={t.tool} className="mb-2 text-sm">
                <Badge tone={t.available ? "ok" : "muted"}>{t.available ? "verified" : "not installed"}</Badge>{" "}
                {t.title} {t.version}
                <div className="text-xs text-muted-foreground">
                  {cleanText(t.reason, 160)}
                  {t.image_bytes ? ` · ${bytes(t.image_bytes)}` : ""}
                </div>
              </div>
            ))}
            <Kv
              k="Playwright"
              v={<Badge tone={rt.data.playwright.available ? "ok" : "muted"}>{rt.data.playwright.detail}</Badge>}
            />
            <p className="mt-1 text-xs text-muted-foreground">
              Browser and ZAP run only inside an environment&apos;s internal network.
            </p>
          </Card>
          <Card title="Native macOS VM (I3)">
            <Badge tone="muted">unavailable</Badge>
            <ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-muted-foreground">
              {rt.data.native_vm.blockers.map((b) => (
                <li key={b}>{cleanText(b, 200)}</li>
              ))}
            </ul>
          </Card>
        </div>
      )}
      <Card title="Runtime environments">
        {!rt.data ? (
          <p className="text-sm text-muted-foreground">Loading…</p>
        ) : rt.data.environments.length === 0 ? (
          <Empty>No runtime environments.</Empty>
        ) : (
          <Table>
            <thead>
              <tr>
                <th>Environment</th>
                <th>Assessment</th>
                <th>Class</th>
                <th>Isolation</th>
                <th>State</th>
                <th>Last verified</th>
              </tr>
            </thead>
            <tbody>
              {rt.data.environments.map((e) => (
                <tr key={e.id}>
                  <td>
                    <button
                      type="button"
                      className="text-primary underline-offset-2 hover:underline"
                      onClick={() => setEnvId(e.id)}
                    >
                      <Mono>{e.id}</Mono>
                    </button>
                  </td>
                  <td>
                    <AssessmentLink id={e.assessment_id} />
                  </td>
                  <td>{e.environment_class}</td>
                  <td>{e.isolation}</td>
                  <td>
                    <StateBadge state={e.state.toUpperCase()} />
                    <div className="text-xs text-muted-foreground">{cleanText(e.state_reason, 160)}</div>
                  </td>
                  <td className="text-xs">{e.last_verified_at ?? "—"}</td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Card>
      {envId && (
        <Card
          title={
            <span>
              Environment <Mono>{envId}</Mono>
            </span>
          }
          actions={
            <button type="button" className="text-xs text-primary" onClick={() => setEnvId(null)}>
              Close
            </button>
          }
        >
          {env.error ? (
            <Notice tone="bad">{env.error.message}</Notice>
          ) : !env.data ? (
            <p className="text-sm text-muted-foreground">Loading…</p>
          ) : (
            <div className="space-y-3">
              <div className="grid gap-4 lg:grid-cols-2">
                <div>
                  <Kv k="State" v={<StateBadge state={env.data.state.toUpperCase()} />} />
                  <Kv
                    k="Isolation"
                    v={`${env.data.isolation} → ${env.data.isolation_report.result ?? "not verified"}`}
                  />
                  <Kv k="Reachability" v={env.data.isolation_report.reachability ?? "—"} />
                  <Kv k="Snapshot commit" v={<Mono>{env.data.replica.snapshot_commit ?? "—"}</Mono>} />
                  <Kv k="Platform" v={env.data.replica.platform ?? "—"} />
                  <Kv k="Baseline" v={<Mono>{(env.data.baseline.fingerprint_sha256 ?? "—").slice(0, 24)}</Mono>} />
                  {env.data.replica.transport && (
                    <>
                      <Kv k="Origin" v={<Mono>{env.data.replica.transport.logical_origin}</Mono>} />
                      {env.data.replica.transport.tls && (
                        <Kv
                          k="TLS"
                          v={
                            <span className="text-xs">
                              {env.data.replica.transport.tls.mode} · {env.data.replica.transport.tls.server_name} ·
                              leaf <Mono>{(env.data.replica.transport.tls.leaf_sha256 ?? "").slice(0, 16)}</Mono> ·{" "}
                              {env.data.replica.transport.tls.trust}
                            </span>
                          }
                        />
                      )}
                    </>
                  )}
                  {Object.entries(env.data.replica.image_digests ?? {}).map(([k, v]) => (
                    <Kv key={k} k={`Image ${k}`} v={<Mono>{v.slice(0, 26)}</Mono>} />
                  ))}
                </div>
                <div>
                  {Object.entries(env.data.isolation_report.static ?? {}).map(([name, checks]) => (
                    <Checks key={name} title={`Static: ${name}`} checks={checks} />
                  ))}
                  <Checks title="Active probe" checks={env.data.isolation_report.probe?.checks} />
                  <Checks title="Relay egress probe" checks={env.data.isolation_report.relay_probe} />
                </div>
              </div>
              <h4 className="text-xs font-semibold text-muted-foreground">Replica versus production</h4>
              <Table>
                <thead>
                  <tr>
                    <th>Dimension</th>
                    <th>Status</th>
                    <th>Limitation</th>
                  </tr>
                </thead>
                <tbody>
                  {(env.data.replica.comparison?.dimensions ?? []).map((d) => (
                    <tr key={d.dimension}>
                      <td>{d.dimension}</td>
                      <td>
                        <Badge tone={d.status === "equal" ? "ok" : d.status === "unknown" ? "muted" : "warn"}>
                          {d.status}
                        </Badge>
                      </td>
                      <td className="text-xs">{cleanText(d.limitation, 200)}</td>
                    </tr>
                  ))}
                </tbody>
              </Table>
              <h4 className="text-xs font-semibold text-muted-foreground">
                Inventory and cleanup (recorded before creation; verified absent after)
              </h4>
              <Table>
                <thead>
                  <tr>
                    <th>Kind</th>
                    <th>Name</th>
                    <th>Created</th>
                    <th>Destroyed</th>
                    <th>Verified absent</th>
                  </tr>
                </thead>
                <tbody>
                  {env.data.inventory.map((r, i) => (
                    <tr key={`${r.name}-${i}`}>
                      <td>{r.kind}</td>
                      <td>
                        <Mono>{r.name}</Mono>
                      </td>
                      <td className="text-xs">{r.created_at ?? "—"}</td>
                      <td className="text-xs">{r.destroyed_at ?? "—"}</td>
                      <td>
                        {r.verified_absent ? (
                          <Badge tone="ok">yes</Badge>
                        ) : (
                          <Badge tone={r.destroyed_at ? "bad" : "muted"}>no</Badge>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </Table>
              <h4 className="text-xs font-semibold text-muted-foreground">Identity checks</h4>
              <ul className="space-y-0.5 text-xs">
                {env.data.identity_checks.map((c, i) => (
                  <li key={i}>
                    <Badge tone={c.result === "verified" ? "ok" : "bad"}>{c.result}</Badge> {c.created_at}{" "}
                    {cleanText(c.detail, 200)}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </Card>
      )}
    </div>
  );
}

export default function Page() {
  return (
    <Suspense fallback={<p className="text-sm text-muted-foreground">Loading…</p>}>
      <Targets />
    </Suspense>
  );
}
