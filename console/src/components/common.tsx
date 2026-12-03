"use client";

import Link from "next/link";
import { Badge } from "@/components/ui/core";
import { stateTone } from "@/lib/format";

export function StateBadge({ state }: { state: string | null | undefined }) {
  return <Badge tone={stateTone(state)}>{state ?? "unknown"}</Badge>;
}

export function Measured({
  value,
  source,
}: {
  value: React.ReactNode;
  source: "measured" | "estimate" | "unavailable" | "reported";
}) {
  const tone = source === "measured" ? "ok" : source === "unavailable" ? "muted" : "warn";
  return (
    <span className="inline-flex flex-wrap items-center gap-1.5">
      <span className="whitespace-nowrap">{value}</span>
      <Badge tone={tone}>{source}</Badge>
    </span>
  );
}

export function AssessmentLink({ id }: { id: string }) {
  return (
    <Link
      className="font-mono text-xs text-primary underline-offset-2 hover:underline"
      href={`/assessment?id=${encodeURIComponent(id)}`}
    >
      {id}
    </Link>
  );
}

export function SimulatedTag({ simulated }: { simulated: boolean | undefined }) {
  return simulated ? (
    <Badge tone="warn" title="Simulated: not a security result">
      SIMULATED
    </Badge>
  ) : null;
}

export function PageTitle({
  title,
  subtitle,
  actions,
}: {
  title: string;
  subtitle?: string;
  actions?: React.ReactNode;
}) {
  return (
    <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
        {subtitle && <p className="text-sm text-muted-foreground">{subtitle}</p>}
      </div>
      {actions}
    </div>
  );
}
