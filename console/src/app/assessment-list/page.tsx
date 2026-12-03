"use client";

import Link from "next/link";
import { useApi } from "@/lib/api";
import { Button, Card, Empty, Table } from "@/components/ui/core";
import { AssessmentLink, PageTitle, StateBadge } from "@/components/common";

type Row = {
  id: string;
  state: string;
  depth: string;
  mode: string;
  target: string;
  created_at: string;
  finished_at: string | null;
};

export default function Assessments() {
  const { data } = useApi<{ assessments: Row[] }>("/api/v1/assessments", 5000);
  return (
    <div className="space-y-4">
      <PageTitle
        title="Assessments"
        actions={
          <Link href="/new">
            <Button>New assessment</Button>
          </Link>
        }
      />
      <Card>
        {!data ? (
          <p className="text-sm text-muted-foreground">Loading…</p>
        ) : data.assessments.length === 0 ? (
          <Empty>No assessments yet.</Empty>
        ) : (
          <Table>
            <thead>
              <tr>
                <th>Assessment</th>
                <th>Target</th>
                <th>Mode</th>
                <th>Depth</th>
                <th>State</th>
                <th>Created</th>
                <th>Finished</th>
              </tr>
            </thead>
            <tbody>
              {data.assessments.map((r) => (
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
                  <td className="text-xs">{r.created_at}</td>
                  <td className="text-xs">{r.finished_at ?? "—"}</td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Card>
    </div>
  );
}
