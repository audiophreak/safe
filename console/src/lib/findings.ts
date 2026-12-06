/** Client-side search/filter/sort over findings the backend returned (display only; no assessment logic). */

export type UnifiedFinding = {
  source: "static" | "ai" | "runtime";
  session?: string;
  id: string;
  title: string;
  severity: string | null;
  status: string;
  confidence: string | null;
  cwe: string[];
  cve: string[];
  cvss: unknown;
  location: string | null;
  discipline: string | null;
  evidence: string[];
  basis: Record<string, unknown>;
  simulated: boolean;
  production_applicability: string | null;
  /** M11 G-33: the evidence class and finding category the reports show (ADR-0041). */
  confirmation_class?: string | null;
  category?: string | null;
};

const SEV_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

export function filterFindings(
  items: UnifiedFinding[],
  f: { q?: string; source?: string; severity?: string; status?: string },
): UnifiedFinding[] {
  const q = (f.q ?? "").trim().toLowerCase();
  return items.filter(
    (x) =>
      (!f.source || x.source === f.source) &&
      (!f.severity || (x.severity ?? "").toLowerCase() === f.severity) &&
      (!f.status || x.status === f.status) &&
      (!q ||
        [x.title, x.location ?? "", x.discipline ?? "", ...(x.cwe ?? []), ...(x.cve ?? []), x.id]
          .join(" ")
          .toLowerCase()
          .includes(q)),
  );
}

export function sortFindings(
  items: UnifiedFinding[],
  by: "severity" | "source" | "status" | "title",
): UnifiedFinding[] {
  const key = (x: UnifiedFinding): string | number =>
    by === "severity"
      ? (SEV_RANK[(x.severity ?? "").toLowerCase()] ?? 9)
      : by === "title"
        ? x.title.toLowerCase()
        : x[by];
  return [...items].sort((a, b) => {
    const ka = key(a);
    const kb = key(b);
    return ka < kb ? -1 : ka > kb ? 1 : a.id.localeCompare(b.id);
  });
}
