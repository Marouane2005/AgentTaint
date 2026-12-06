"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useRef, useState, type ReactNode } from "react";
import {
  Activity,
  ChartColumn,
  ChevronDown,
  FileDiff,
  FlaskConical,
  History,
  KeyRound,
  LayoutDashboard,
  Radio,
  ScrollText,
  Search,
  Share2,
  ShieldCheck,
  Waypoints,
} from "lucide-react";
import { TokenGate } from "@/components/TokenGate";
import { useDemoMode } from "@/lib/useDemoMode";

type Tab = { href: string; label: string; icon: typeof Activity };

const TABS: Tab[] = [
  { href: "/overview", label: "Overview", icon: LayoutDashboard },
  { href: "/activity", label: "Live activity", icon: Activity },
  { href: "/demo", label: "Run a scenario", icon: Waypoints },
  { href: "/provenance", label: "Provenance", icon: Share2 },
  { href: "/audit", label: "Audit", icon: ScrollText },
  { href: "/confirmations", label: "Confirmations", icon: ShieldCheck },
  { href: "/reconstruction", label: "Reconstruction", icon: Search },
  { href: "/gateway", label: "Gateway", icon: Radio },
  { href: "/benchmarks", label: "Benchmarks", icon: FlaskConical },
];

// The AgentTaint Pro pages sit behind one menu so the bar stays a single row.
const PRO_TABS: Tab[] = [
  { href: "/history", label: "Decision history", icon: History },
  { href: "/policies", label: "Policy versions", icon: FileDiff },
  { href: "/reports", label: "Team reports", icon: ChartColumn },
  { href: "/license", label: "License", icon: KeyRound },
];

function TabLink({ tab, pathname }: { tab: Tab; pathname: string }) {
  const active = pathname.startsWith(tab.href);
  const Icon = tab.icon;
  return (
    <Link
      href={tab.href}
      className={active ? "active" : undefined}
      aria-current={active ? "page" : undefined}
    >
      <Icon size={15} aria-hidden /> {tab.label}
    </Link>
  );
}

/** Disclosure menu on wide screens; a plain labelled group inside the phone menu. */
function ProGroup({ pathname }: { pathname: string }) {
  const [open, setOpen] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  const inGroup = PRO_TABS.some((t) => pathname.startsWith(t.href));
  useEffect(() => setOpen(false), [pathname]);
  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (!root.current?.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setOpen(false);
        button.current?.focus();
      }
    };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);
  return (
    <div className={open ? "nav-group open" : "nav-group"} ref={root}>
      <button
        ref={button}
        type="button"
        className={inGroup ? "nav-group-toggle active" : "nav-group-toggle"}
        aria-expanded={open}
        aria-controls="pro-nav"
        onClick={() => setOpen((v) => !v)}
      >
        Pro
        <ChevronDown size={14} aria-hidden />
      </button>
      <div id="pro-nav" className="nav-group-menu" role="group" aria-label="AgentTaint Pro">
        <span className="nav-group-heading" aria-hidden>
          AgentTaint Pro
        </span>
        {PRO_TABS.map((t) => (
          <TabLink key={t.href} tab={t} pathname={pathname} />
        ))}
      </div>
    </div>
  );
}

// Product site pages render without the console frame.
const SITE_PREFIXES = [
  "/product",
  "/pricing",
  "/limitations",
  "/admin",
  "/terms",
  "/privacy",
  "/refunds",
];

export function Shell({ children }: { children: ReactNode }) {
  const pathname = usePathname() || "/";
  const demo = useDemoMode();
  const [menuOpen, setMenuOpen] = useState(false);
  useEffect(() => setMenuOpen(false), [pathname]);
  if (SITE_PREFIXES.some((p) => pathname.startsWith(p))) {
    return <>{children}</>;
  }
  return (
    <div className="app-frame">
      <header className={menuOpen ? "topnav menu-open" : "topnav"}>
        <Link href={demo ? "/product" : "/overview"} className="topnav-brand">
          <span className="brand-glyph" aria-hidden>
            AT
          </span>
          <strong>AgentTaint</strong>
        </Link>
        <button
          type="button"
          className="menu-toggle"
          aria-expanded={menuOpen}
          aria-controls="main-nav"
          onClick={() => setMenuOpen((v) => !v)}
        >
          <span aria-hidden>{menuOpen ? "✕" : "☰"}</span> Menu
        </button>
        <nav id="main-nav" aria-label="Main" className={menuOpen ? "open" : undefined}>
          {TABS.map((t) => (
            <TabLink key={t.href} tab={t} pathname={pathname} />
          ))}
          <ProGroup pathname={pathname} />
        </nav>
        {demo ? (
          <span className="research-chip" title="Mock tools and synthetic scenarios only">
            Public demo<span className="chip-more"> · synthetic data · approvals locked</span>
          </span>
        ) : (
          <span className="research-chip" title="Synthetic + adversarial evidence only">
            AgentTaint 1.0
          </span>
        )}
      </header>
      <main className={pathname.startsWith("/provenance") ? "frame-main full" : "frame-main"}>
        <TokenGate />
        {children}
      </main>
    </div>
  );
}
