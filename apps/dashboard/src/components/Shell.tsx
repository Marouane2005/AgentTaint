"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState, type ReactNode } from "react";
import {
  Activity,
  FlaskConical,
  LayoutDashboard,
  Radio,
  ScrollText,
  Search,
  Share2,
  ShieldCheck,
  Sparkles,
  Waypoints,
} from "lucide-react";
import { TokenGate } from "@/components/TokenGate";
import { fetchCapabilities } from "@/lib/api";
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

/**
 * One "Pro" entry. The server's /api/v1/capabilities decides where it points: the Pro
 * plugin's own UI when a plugin is loaded there, otherwise the public pricing page.
 * It only links; it unlocks nothing (Pro routes do not exist on a free server).
 */
function ProLink({ pathname }: { pathname: string }) {
  const [uiPath, setUiPath] = useState<string | null>(null);
  useEffect(() => {
    let live = true;
    fetchCapabilities()
      .then((caps) => {
        if (live && typeof caps.ui === "string" && caps.ui.startsWith("/pro/")) setUiPath(caps.ui);
      })
      .catch(() => {
        /* capabilities unavailable (auth not entered yet, older server): link to pricing */
      });
    return () => {
      live = false;
    };
  }, []);
  if (uiPath) {
    return (
      <a href={uiPath}>
        <Sparkles size={15} aria-hidden /> Pro
      </a>
    );
  }
  return <TabLink tab={{ href: "/pricing", label: "Pro", icon: Sparkles }} pathname={pathname} />;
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
  "/challenge",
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
          <ProLink pathname={pathname} />
        </nav>
        {demo ? (
          <span className="research-chip" title="Mock tools and synthetic scenarios only">
            Public demo<span className="chip-more"> · synthetic data · approvals locked</span>
          </span>
        ) : (
          <span className="research-chip" title="Synthetic + adversarial evidence only">
            AgentTaint 1.0.1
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
