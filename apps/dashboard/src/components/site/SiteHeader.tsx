import Link from "next/link";
import { SELLER, SUPPORT_EMAIL } from "@/lib/site";

export function SiteHeader() {
  return (
    <header className="site-header">
      <Link href="/product" className="site-brand">
        <span className="brand-glyph" aria-hidden>
          AT
        </span>
        <strong>AgentTaint</strong>
      </Link>
      <nav aria-label="Site">
        <Link href="/product#install">Install</Link>
        <Link href="/product#how">How it works</Link>
        <Link href="/product#pricing">Open source &amp; support</Link>
        <Link href="/limitations">Limitations</Link>
        <Link href="/demo" className="site-cta">
          Live demo
        </Link>
      </nav>
    </header>
  );
}

export function SiteFooter() {
  return (
    <footer className="site-footer">
      <span>
        © 2026 AgentTaint · {SELLER} · Contact:{" "}
        <a href={`mailto:${SUPPORT_EMAIL}`}>{SUPPORT_EMAIL}</a>
      </span>
      <span>
        <Link href="/product#pricing">Open source &amp; support</Link> · <Link href="/limitations">Limitations</Link>{" "}
        · <Link href="/terms">Terms of Service</Link> · <Link href="/privacy">Privacy Policy</Link>{" "}
        · <Link href="/refunds">Refund Policy</Link>
      </span>
      <a
        className="site-footer-badge"
        href="https://launchnest.io/p/agenttaint-provenance-firewall-for-mcp-tool-calls"
        target="_blank"
        rel="noopener"
      >
        {/* eslint-disable-next-line @next/next/no-img-element -- keep the official badge URL in the served HTML */}
        <img
          src="https://launchnest.io/badge/agenttaint-provenance-firewall-for-mcp-tool-calls.svg?variant=listed"
          alt="AgentTaint · Provenance firewall for MCP tool calls on LaunchNest"
          width={220}
          height={56}
        />
      </a>
    </footer>
  );
}
