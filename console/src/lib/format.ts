/** Formatting and display logic shared by the views (pure, unit-tested). */

export function bytes(n: number | null | undefined): string {
  if (n === null || n === undefined || !Number.isFinite(n)) return "unavailable";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

export function ageSeconds(iso: string | null | undefined, now = Date.now()): number | null {
  if (!iso) return null;
  const t = Date.parse(iso);
  return Number.isNaN(t) ? null : Math.max(0, (now - t) / 1000);
}

export function duration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined) return "—";
  const s = Math.floor(seconds);
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const r = s % 60;
  return h ? `${h}h ${m}m` : m ? `${m}m ${r}s` : `${r}s`;
}

export type Tone = "ok" | "warn" | "bad" | "info" | "muted";

const STATE_TONE: Record<string, Tone> = {
  COMPLETED: "ok",
  COMPLETED_WITH_LIMITATIONS: "warn",
  FAILED: "bad",
  INTERRUPTED: "bad",
  STOPPED: "muted",
  CANCELLED: "muted",
  BLOCKED: "bad",
  RUNNING: "info",
  PREPARING: "info",
  QUEUED: "info",
  READY: "info",
  WAITING_FOR_APPROVAL: "warn",
  WAITING_FOR_DEPENDENCY: "warn",
  WAITING_FOR_IMPORT: "warn",
  STOP_REQUESTED: "warn",
  STOPPING: "warn",
};

export function stateTone(state: string | null | undefined): Tone {
  return (state && STATE_TONE[state]) || "muted";
}

/** "12 of 40 work units" — only from counted units; never an estimate. */
export function countedProgress(done: number | undefined, total: number | undefined): string | null {
  if (!total || done === undefined) return null;
  return `${done} of ${total} work units`;
}

export function cleanText(v: unknown, max = 2000): string {
  // Rendered through React text nodes only (escaped); this just bounds and stringifies hostile content.
  const s = typeof v === "string" ? v : v === null || v === undefined ? "" : JSON.stringify(v);
  return s.length > max ? `${s.slice(0, max)}…` : s;
}
