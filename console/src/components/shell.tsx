"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState, useSyncExternalStore } from "react";
import {
  Activity,
  CheckSquare,
  FileSearch,
  FileText,
  Gauge,
  History,
  Moon,
  PlusCircle,
  Server,
  Settings,
  ShieldCheck,
  Sun,
} from "lucide-react";
import { cn } from "cn";
import { loadSession, useApi, type Session } from "@/lib/api";
import { Badge, Notice } from "@/components/ui/core";

const NAV = [
  { href: "/", label: "Dashboard", icon: Gauge },
  { href: "/new", label: "New assessment", icon: PlusCircle },
  { href: "/assessment-list", label: "Assessments", icon: Activity },
  { href: "/approvals", label: "Approvals", icon: CheckSquare },
  { href: "/findings", label: "Findings & evidence", icon: FileSearch },
  { href: "/reports", label: "Reports & release", icon: FileText },
  { href: "/governance", label: "Risk & remediation", icon: ShieldCheck },
  { href: "/targets", label: "Targets & isolation", icon: Server },
  { href: "/audit", label: "Audit trail", icon: History },
  { href: "/settings", label: "Settings", icon: Settings },
];

type Health = { status: string };

const darkQuery = () => window.matchMedia("(prefers-color-scheme: dark)");
function subscribeScheme(cb: () => void) {
  const mq = darkQuery();
  mq.addEventListener("change", cb);
  return () => mq.removeEventListener("change", cb);
}
type Pending = { approvals: unknown[] };

export function Shell({ children }: { children: React.ReactNode }) {
  const path = usePathname();
  const [session, setSession] = useState<Session | null>(null);
  const systemDark = useSyncExternalStore(
    subscribeScheme,
    () => darkQuery().matches,
    () => false,
  );
  const [override, setOverride] = useState<boolean | null>(null); // not persisted: no browser storage
  const dark = override ?? systemDark;
  useEffect(() => {
    void loadSession().then(setSession);
  }, []);
  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
  }, [dark]);
  const signedIn = session?.principal === "session";
  const health = useApi<Health>("/api/v1/health", 15000);
  const pending = useApi<Pending>(signedIn ? "/api/v1/approvals?state=PENDING" : null, 10000);
  const nPending = pending.data?.approvals.length ?? 0;
  return (
    <div className="flex min-h-screen flex-col md:flex-row">
      <div id="safe-live-polite" aria-live="polite" aria-atomic="true" className="sr-only" />
      <div id="safe-live-assertive" aria-live="assertive" aria-atomic="true" className="sr-only" />
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:absolute focus:top-2 focus:left-2 focus:z-50 focus:rounded-md focus:bg-background focus:px-3 focus:py-2 focus:text-sm"
      >
        Skip to main content
      </a>
      <aside className="border-b bg-sidebar md:w-60 md:shrink-0 md:border-r md:border-b-0">
        <div className="flex items-center justify-between px-4 py-3">
          <Link href="/" className="text-base font-semibold tracking-tight">
            SAFE Console
          </Link>
          <button
            type="button"
            aria-label={dark ? "Switch to light mode" : "Switch to dark mode"}
            className="rounded-md p-1.5 hover:bg-muted"
            onClick={() => setOverride(!dark)}
          >
            {dark ? <Sun className="size-4" /> : <Moon className="size-4" />}
          </button>
        </div>
        <nav aria-label="Main" className="flex gap-1 overflow-x-auto px-2 pb-2 md:flex-col md:overflow-visible">
          {NAV.map(({ href, label, icon: Icon }) => {
            const active = href === "/" ? path === "/" : path.startsWith(href);
            return (
              <Link
                key={href}
                href={href}
                aria-current={active ? "page" : undefined}
                className={cn(
                  "flex items-center gap-2 rounded-lg px-2.5 py-1.5 text-sm whitespace-nowrap hover:bg-muted",
                  active && "bg-muted font-medium",
                )}
              >
                <Icon className="size-4" aria-hidden />
                {label}
                {href === "/approvals" && nPending > 0 && <Badge tone="warn">{nPending}</Badge>}
              </Link>
            );
          })}
        </nav>
        <div className="hidden px-4 py-3 text-xs text-muted-foreground md:block">
          Service: {health.data ? <Badge tone="ok">{health.data.status}</Badge> : <Badge tone="bad">unreachable</Badge>}
          <p className="mt-2">Loopback only · real AI inference disabled</p>
        </div>
      </aside>
      <main id="main" tabIndex={-1} className="min-w-0 flex-1 p-4 outline-none md:p-6">
        {session === null ? (
          <p className="text-sm text-muted-foreground">Connecting…</p>
        ) : !signedIn ? (
          <div className="mx-auto max-w-xl space-y-3 pt-10">
            <h1 className="text-xl font-semibold">Sign-in required</h1>
            <Notice tone="warn">
              This console needs a SAFE session. Run <code>safe console</code> (or <code>safe open</code>) in a
              terminal; it opens a one-time sign-in link for this browser.
            </Notice>
          </div>
        ) : (
          children
        )}
      </main>
    </div>
  );
}
