"use client";

import { useState } from "react";
import { useApi } from "@/lib/api";
import { cleanText } from "@/lib/format";
import { Badge, Card, Empty, Field, Input, Select, Table } from "@/components/ui/core";
import { AssessmentLink, PageTitle } from "@/components/common";

type Ev = {
  seq: number;
  assessment_id: string | null;
  type: string;
  level: string;
  created_at: string;
  payload: Record<string, unknown>;
};
const TYPES = [
  "",
  "state",
  "phase",
  "security",
  "dynamic",
  "approval",
  "runtime",
  "ai",
  "service",
  "supervision",
  "cleanup",
  "warning",
  "error",
];

export default function Audit() {
  const [type, setType] = useState("");
  const [assessment, setAssessment] = useState("");
  const qs = new URLSearchParams({ limit: "300" });
  if (type) qs.set("type", type);
  if (/^asm_[0-9a-zA-Z]{1,36}$/.test(assessment)) qs.set("assessment", assessment);
  const { data, error } = useApi<{ events: Ev[] }>(`/api/v1/audit?${qs.toString()}`, 5000);
  return (
    <div className="space-y-4">
      <PageTitle title="Audit trail" subtitle="Durable, append-only event log (redacted). Newest first." />
      <Card>
        <div className="grid gap-2 md:grid-cols-3">
          <Field label="Type" htmlFor="a-type">
            <Select id="a-type" value={type} onChange={(e) => setType(e.target.value)}>
              {TYPES.map((t) => (
                <option key={t} value={t}>
                  {t || "all"}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="Assessment" htmlFor="a-asm">
            <Input
              id="a-asm"
              value={assessment}
              onChange={(e) => setAssessment(e.target.value.trim())}
              placeholder="asm_…"
            />
          </Field>
        </div>
      </Card>
      <Card>
        {error ? (
          <p className="text-sm text-destructive">{error.message}</p>
        ) : !data ? (
          <p className="text-sm text-muted-foreground">Loading…</p>
        ) : data.events.length === 0 ? (
          <Empty>No events.</Empty>
        ) : (
          <Table>
            <thead>
              <tr>
                <th>#</th>
                <th>Time</th>
                <th>Type</th>
                <th>Assessment</th>
                <th>Payload</th>
              </tr>
            </thead>
            <tbody>
              {data.events.map((e) => (
                <tr key={e.seq}>
                  <td className="text-xs">{e.seq}</td>
                  <td className="text-xs whitespace-nowrap">{e.created_at}</td>
                  <td>
                    <Badge
                      tone={
                        e.level === "error" || e.type === "security" ? "bad" : e.level === "warning" ? "warn" : "muted"
                      }
                    >
                      {e.type}
                    </Badge>
                  </td>
                  <td>{e.assessment_id ? <AssessmentLink id={e.assessment_id} /> : "—"}</td>
                  <td className="max-w-xl font-mono text-xs break-all">{cleanText(e.payload, 600)}</td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Card>
    </div>
  );
}
