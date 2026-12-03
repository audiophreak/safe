import { describe, expect, it } from "vitest";
import { filterFindings, sortFindings, type UnifiedFinding } from "./findings";

const f = (o: Partial<UnifiedFinding>): UnifiedFinding => ({
  source: "static",
  id: "x",
  title: "t",
  severity: "low",
  status: "observed",
  confidence: null,
  cwe: [],
  cve: [],
  cvss: null,
  location: null,
  discipline: null,
  evidence: [],
  basis: {},
  simulated: false,
  production_applicability: null,
  ...o,
});

describe("findings filter and sort", () => {
  const items = [
    f({ id: "a", title: "SQL injection", severity: "high", source: "static", cwe: ["CWE-89"] }),
    f({
      id: "b",
      title: "Reflected XSS",
      severity: "medium",
      source: "runtime",
      status: "runtime_confirmed",
      location: "/search?q",
    }),
    f({ id: "c", title: "<img src=x onerror=alert(1)>", severity: "critical", source: "ai", status: "ai_suspected" }),
  ];
  it("filters by text across title, location and CWE", () => {
    expect(filterFindings(items, { q: "cwe-89" }).map((x) => x.id)).toEqual(["a"]);
    expect(filterFindings(items, { q: "/search" }).map((x) => x.id)).toEqual(["b"]);
  });
  it("filters by source, severity and status", () => {
    expect(filterFindings(items, { source: "runtime" }).map((x) => x.id)).toEqual(["b"]);
    expect(filterFindings(items, { severity: "critical" }).map((x) => x.id)).toEqual(["c"]);
    expect(filterFindings(items, { status: "ai_suspected" }).map((x) => x.id)).toEqual(["c"]);
  });
  it("sorts by severity rank, then id", () => {
    expect(sortFindings(items, "severity").map((x) => x.id)).toEqual(["c", "a", "b"]);
    expect(sortFindings(items, "title").map((x) => x.id)).toEqual(["c", "b", "a"]);
  });
  it("never mutates its input", () => {
    const copy = [...items];
    sortFindings(items, "severity");
    expect(items).toEqual(copy);
  });
});
