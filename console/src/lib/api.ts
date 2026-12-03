"use client";

import { useCallback, useEffect, useRef, useState } from "react";

/**
 * Same-origin client for the SAFE local API. The session is an HttpOnly cookie set by the launch
 * flow; the CSRF token is held in memory only (fetched from /auth/session after every load) and
 * sent on mutations. Nothing is written to browser storage. The backend enforces every rule; the
 * UI only mirrors capabilities the backend reports.
 */
export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

let csrf: string | null = null;
let sessionPromise: Promise<Session> | null = null;

export type Session = { principal: string | null; csrf_token: string | null };

export function loadSession(force = false): Promise<Session> {
  if (!sessionPromise || force) {
    sessionPromise = fetch("/auth/session", { credentials: "same-origin", cache: "no-store" })
      .then((r) => (r.ok ? (r.json() as Promise<Session>) : { principal: null, csrf_token: null }))
      .then((s) => {
        csrf = s.csrf_token;
        return s;
      })
      .catch(() => ({ principal: null, csrf_token: null }));
  }
  return sessionPromise;
}

export async function api<T>(path: string, init: { method?: string; body?: unknown } = {}): Promise<T> {
  const method = init.method ?? "GET";
  const headers: Record<string, string> = { Accept: "application/json" };
  if (method !== "GET") {
    await loadSession();
    headers["Content-Type"] = "application/json";
    if (csrf) headers["X-SAFE-CSRF"] = csrf;
  }
  const r = await fetch(path, {
    method,
    headers,
    credentials: "same-origin",
    cache: "no-store",
    body: init.body === undefined ? undefined : JSON.stringify(init.body),
  });
  const text = await r.text();
  let data: unknown = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = null;
  }
  if (!r.ok) {
    const err = (data as { error?: { code?: string; message?: string } } | null)?.error;
    throw new ApiError(r.status, err?.code ?? "http_error", err?.message ?? `HTTP ${r.status}`);
  }
  return data as T;
}

export function useApi<T>(path: string | null, intervalMs = 0) {
  type St = { path: string | null; data: T | null; error: ApiError | null };
  const [state, setState] = useState<St>({ path: null, data: null, error: null });
  const latest = useRef(path);
  useEffect(() => {
    latest.current = path;
  }, [path]);
  const reload = useCallback(async () => {
    if (!path) return;
    try {
      const d = await api<T>(path);
      if (latest.current === path) setState({ path, data: d, error: null });
    } catch (e) {
      const err = e instanceof ApiError ? e : new ApiError(0, "network", "SAFE service not reachable");
      if (latest.current === path) setState((s) => ({ path, data: s.path === path ? s.data : null, error: err }));
    }
  }, [path]);
  useEffect(() => {
    if (!path) return;
    const first = setTimeout(() => void reload(), 0);
    const t = intervalMs ? setInterval(() => void reload(), intervalMs) : undefined;
    return () => {
      clearTimeout(first);
      if (t) clearInterval(t);
    };
  }, [path, intervalMs, reload]);
  const fresh = state.path === path;
  return {
    data: fresh ? state.data : null,
    error: fresh ? state.error : null,
    loading: path !== null && !fresh,
    reload,
  };
}

/** Wall-clock time that re-renders every ``intervalMs`` (for expiry displays; never computed during render). */
export function useNow(intervalMs = 5000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), intervalMs);
    return () => clearInterval(t);
  }, [intervalMs]);
  return now;
}

export type SafeEvent = {
  seq: number;
  assessment_id: string | null;
  type: string;
  level: string;
  created_at: string;
  payload: Record<string, unknown>;
};

/** Authenticated SSE with durable replay: the browser resends Last-Event-ID on every reconnect. */
export function useEvents(assessmentId: string | null | undefined, onEvent: (e: SafeEvent) => void) {
  const [connected, setConnected] = useState(false);
  const [expired, setExpired] = useState(false);
  const handler = useRef(onEvent);
  useEffect(() => {
    handler.current = onEvent;
  }, [onEvent]);
  useEffect(() => {
    if (assessmentId === undefined) return;
    const url = assessmentId
      ? `/api/v1/assessments/${encodeURIComponent(assessmentId)}/events/stream`
      : "/api/v1/events/stream";
    const es = new EventSource(url, { withCredentials: true });
    const types = [
      "state",
      "phase",
      "work_unit",
      "progress",
      "heartbeat",
      "log",
      "warning",
      "error",
      "resource",
      "model_usage",
      "checkpoint",
      "reconciliation",
      "cleanup",
      "supervision",
      "service",
      "ai",
      "security",
      "dynamic",
      "approval",
      "runtime",
      "worker_start",
      "worker_exit",
    ];
    const listener = (m: MessageEvent<string>) => {
      try {
        handler.current(JSON.parse(m.data) as SafeEvent);
      } catch {
        /* ignore malformed frames */
      }
    };
    types.forEach((t) => es.addEventListener(t, listener as EventListener));
    es.addEventListener("session_expired", () => {
      setExpired(true);
      es.close();
    });
    es.onopen = () => setConnected(true);
    es.onerror = () => setConnected(false);
    return () => es.close();
  }, [assessmentId]);
  return { connected, expired };
}
