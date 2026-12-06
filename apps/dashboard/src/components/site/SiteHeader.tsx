import Link from "next/link";
import { GITHUB_URL, PYPI_URL, SELLER, SUPPORT_EMAIL } from "@/lib/site";
import { THEME_BOOT, ThemeToggle } from "./ThemeToggle";

/** `quietCta` drops the filled demo button on pages that have their own primary action. */
export function SiteHeader({ quietCta = false }: { quietCta?: boolean }) {
  return (
    <>
      <script dangerouslySetInnerHTML={{ __html: THEME_BOOT }} />
      <a className="skip-link" href="#main">
        Skip to content
      </a>
      <header className="site-header">
        <Link href="/product" className="site-brand">
          <span className="brand-glyph" aria-hidden>
            AT
          </span>
          <strong>AgentTaint</strong>
        </Link>
        <nav aria-label="Site">
          <Link href="/product#install">Install</Link>
          <Link href="/product#features">Features</Link>
          <Link href="/product#results">Results</Link>
          <Link href="/pricing">Pricing</Link>
          <a href={GITHUB_URL} rel="noopener">
            GitHub
          </a>
          <Link href="/demo" className={quietCta ? "site-cta quiet" : "site-cta"}>
            Live demo
          </Link>
        </nav>
        <ThemeToggle />
      </header>
    </>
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
        <a href={GITHUB_URL} rel="noopener">
          GitHub
        </a>{" "}
        ·{" "}
        <a href={PYPI_URL} rel="noopener">
          PyPI
        </a>{" "}
        · <Link href="/pricing">Pricing</Link> ·{" "}
        <Link href="/limitations">Limitations</Link> · <Link href="/terms">Terms of Service</Link>{" "}
        · <Link href="/privacy">Privacy Policy</Link> · <Link href="/refunds">Refund Policy</Link>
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
          loading="lazy"
        />
      </a>
    </footer>
  );
}
