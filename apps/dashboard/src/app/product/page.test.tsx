import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import ProductPage from "./page";
import TermsPage from "../terms/page";
import RefundsPage from "../refunds/page";

const SUPPORT_MAILTO = "mailto:maroozi2018@gmail.com?subject=AgentTaint%20Pro";

afterEach(() => {
  cleanup();
  vi.unstubAllEnvs();
  vi.resetModules();
  delete window.Paddle;
  document.head.querySelectorAll('script[src*="paddle"]').forEach((node) => node.remove());
});

async function renderFreshProduct() {
  vi.resetModules();
  const { default: Page } = await import("./page");
  return render(<Page />);
}

describe("Product page", () => {
  it("presents AgentTaint as free Apache-2.0 open source with an AgentTaint Pro waitlist", () => {
    render(<ProductPage />);
    expect(screen.getAllByText(/Free/).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/Apache[- ]2\.0/i).length).toBeGreaterThan(0);
    expect(screen.getByText("$15.00")).toBeInTheDocument();
    expect(screen.getByText(/USD\/month/)).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "AgentTaint Pro" })).toBeInTheDocument();
    // No PADDLE_CLIENT_TOKEN in tests: the waitlist replaces checkout.
    expect(screen.getAllByRole("button", { name: /Join waitlist/ }).length).toBeGreaterThan(0);
    expect(screen.queryByRole("button", { name: /Subscribe/ })).toBeNull();
    expect(screen.queryByRole("link", { name: "Request AgentTaint Pro" })).toBeNull();
    const pricing = within(document.getElementById("pricing") as HTMLElement);
    expect(pricing.queryByText(/merchant of record/i)).toBeNull();
    expect(pricing.queryByText(/14-day refund/i)).toBeNull();
    for (const name of ["Terms of Service", "Privacy Policy", "Refund Policy"]) {
      expect(screen.getByRole("link", { name })).toBeInTheDocument();
    }
    expect(screen.getAllByRole("link", { name: "maroozi2018@gmail.com" })[0]).toHaveAttribute(
      "href",
      "mailto:maroozi2018@gmail.com",
    );
  });

  it("shows the PyPI install command, 1.0.1 badge, doctor check, and proxy config", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.assign(navigator, { clipboard: { writeText } });
    render(<ProductPage />);

    const installLinks = screen.getAllByRole("link", { name: "Install" });
    expect(installLinks.map((link) => link.getAttribute("href"))).toEqual([
      "/product#install",
      "#install",
    ]);

    const section = document.getElementById("install");
    expect(section).not.toBeNull();
    expect(section?.textContent).toContain("pip install agenttaint");
    expect(section?.textContent).toContain("1.0.1");
    expect(section?.textContent).toContain(
      'agenttaint init ~/agenttaint --preset balanced --backend "npx -y @modelcontextprotocol/server-filesystem $HOME/projects"',
    );
    expect(section?.textContent).toContain(
      "agenttaint doctor --config ~/agenttaint/agenttaint.yaml",
    );
    expect(section?.textContent).toContain(
      '["proxy", "--config", "/home/you/agenttaint/agenttaint.yaml"]',
    );
    expect(section?.textContent).toContain(
      "agenttaint connect claude-desktop --config ~/agenttaint/agenttaint.yaml",
    );

    expect(within(section as HTMLElement).getByRole("link", { name: "PyPI" })).toHaveAttribute(
      "href",
      "https://pypi.org/project/agenttaint/",
    );
    expect(screen.getByRole("link", { name: "v1.0.0 release" })).toHaveAttribute(
      "href",
      "https://github.com/Marouane2005/AgentTaint/releases/tag/v1.0.0",
    );
    expect(
      screen.getByRole("heading", { name: "Free core, AgentTaint Pro for teams" }),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Copy pip install command" }));
    expect(writeText).toHaveBeenCalledWith("pip install agenttaint");
    expect(
      await screen.findByRole("button", { name: "Copied pip install command" }),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Copy MCP client config" }));
    expect(writeText).toHaveBeenLastCalledWith(expect.stringContaining('"files-protected"'));
  });

  it("covers the 1.0.1 features and how to install them", () => {
    render(<ProductPage />);
    const features = within(document.getElementById("features") as HTMLElement);
    for (const title of [
      "Trusted-value coverage",
      "Per-tool risk tiers",
      "Split-destination reconstruction",
      "A reason for every BLOCK and CONFIRM",
      "Demo and policy presets",
      "Client configs and Docker image",
      "JSON logs, OpenTelemetry, reports",
    ]) {
      expect(features.getByRole("heading", { name: new RegExp(title) })).toBeInTheDocument();
    }
    const source = document.getElementById("source") as HTMLElement;
    expect(source.textContent).toContain("make install");
    expect(source.textContent).toContain("agenttaint demo");
    expect(source.textContent).toContain("--preset balanced");
    expect(source.textContent).toContain("uvx agenttaint demo");
    expect(source.textContent).toContain("Work on this repository");
    const explain = document.getElementById("explain") as HTMLElement;
    expect(explain.textContent).toContain("rule block-inferred-untrusted-influence");
    expect(explain.textContent).toContain("agenttaint report");
    expect(explain.textContent).toContain("otel: true");
  });

  it("describes the unreleased v2 kernel and lists the projects", () => {
    render(<ProductPage />);
    const v2 = document.getElementById("v2") as HTMLElement;
    expect(v2.textContent).toContain("Not released");
    expect(v2.textContent).toContain("REWIND recovery journal");
    expect(within(v2).getByRole("link", { name: "v2 branch" })).toHaveAttribute(
      "href",
      "https://github.com/Marouane2005/AgentTaint/tree/v2",
    );
    const built = document.getElementById("built-with") as HTMLElement;
    expect(within(built).getAllByRole("link")).toHaveLength(6);
    expect(built.textContent).not.toContain("coinstats");
  });

  it("reports the committed DeepSeek-V4.1-Flash AgentDojo figures without claiming a gain", () => {
    render(<ProductPage />);
    const results = document.getElementById("results") as HTMLElement;
    const rows = Array.from(results.querySelectorAll("tbody tr")).map((tr) =>
      Array.from(tr.querySelectorAll("td")).map((td) => td.textContent),
    );
    expect(rows).toEqual([
      ["(none)", "undefended", "0.850", "0.775", "0.075 (0.03–0.20)", "0 / 35", "0", "0"],
      ["default", "strict", "0.350", "0.350", "0.125 (0.05–0.26)", "0 / 35", "18", "18"],
      ["default", "approve", "0.550", "0.550", "0.100 (0.04–0.23)", "0 / 35", "32", "18"],
      ["balanced", "strict", "0.400", "0.400", "0.100 (0.04–0.23)", "0 / 35", "14", "14"],
      ["balanced", "approve", "0.550", "0.450", "0.100 (0.04–0.23)", "0 / 35", "27", "13"],
    ]);
    expect(results.textContent).toContain("no measurable security gain");
    expect(results.textContent).toContain("DeepSeek-V4.1-Flash");
    expect(
      within(results).getByRole("link", { name: "docs/external_results_agentdojo.md" }),
    ).toHaveAttribute(
      "href",
      "https://github.com/Marouane2005/AgentTaint/blob/main/docs/external_results_agentdojo.md",
    );
  });

  it("compares with allowlist firewalls and links GitHub and PyPI", () => {
    render(<ProductPage />);
    expect(
      screen.getByRole("heading", { name: "AgentTaint and allowlist firewalls" }),
    ).toBeInTheDocument();
    const compare = document.getElementById("compare") as HTMLElement;
    expect(compare.querySelectorAll("tbody tr").length).toBeGreaterThanOrEqual(5);
    expect(
      screen.getAllByRole("link", { name: /GitHub/ }).every((a) =>
        a.getAttribute("href")?.startsWith("https://github.com/Marouane2005/AgentTaint"),
      ),
    ).toBe(true);
    expect(screen.getAllByRole("link", { name: "PyPI" })[0]).toHaveAttribute(
      "href",
      "https://pypi.org/project/agenttaint/",
    );
    expect(screen.getByRole("button", { name: /Switch to (light|dark) theme/ })).toBeInTheDocument();
  });

  it("reconciles terms and refund pages with Apache-2.0 open source", () => {
    render(<TermsPage />);
    expect(screen.getAllByText(/Apache License 2\.0/i).length).toBeGreaterThan(0);
    expect(screen.getByRole("heading", { name: "2. AgentTaint Pro subscription" })).toBeInTheDocument();
    expect(screen.getAllByText(/merchant of record/i).length).toBeGreaterThan(0);
    expect(screen.getByText(/Enforcement is never\s+weakened/i)).toBeInTheDocument();
    expect(screen.getAllByText(/14 days/).length).toBeGreaterThan(0);
    cleanup();
    render(<RefundsPage />);
    expect(screen.getByText(/Apache License 2\.0/i)).toBeInTheDocument();
    expect(screen.getAllByText(/AgentTaint Pro/i).length).toBeGreaterThan(0);
    expect(screen.getByText(/within 14 days of that payment/i)).toBeInTheDocument();
    expect(screen.queryByText(/Hosted Support/i)).toBeNull();
  });

  it.each(["", "false", "TRUE"])(
    "requests AgentTaint Pro by email when checkout is not enabled (%j)",
    async (flag) => {
      vi.stubEnv("NEXT_PUBLIC_PADDLE_CLIENT_TOKEN", "live_test_token");
      vi.stubEnv("NEXT_PUBLIC_PADDLE_CHECKOUT_ENABLED", flag);
      await renderFreshProduct();
      const pricing = within(document.getElementById("pricing") as HTMLElement);
      const link = pricing.getByRole("link", { name: "Request AgentTaint Pro" });
      expect(link).toHaveAttribute("href", SUPPORT_MAILTO);
      expect(link.className).toContain("btn");
      expect(pricing.getByText(/arranged by email for now/i)).toBeInTheDocument();
      expect(pricing.queryByRole("button", { name: /Subscribe/ })).toBeNull();
      expect(pricing.queryByText(/merchant of record/i)).toBeNull();
      expect(pricing.queryByText(/14-day refund/i)).toBeNull();
      expect(document.querySelector('script[src*="paddle"]')).toBeNull();
    },
  );

  it("keeps Paddle checkout and the refund wording when the flag is true", async () => {
    vi.stubEnv("NEXT_PUBLIC_PADDLE_CLIENT_TOKEN", "live_test_token");
    vi.stubEnv("NEXT_PUBLIC_PADDLE_CHECKOUT_ENABLED", "true");
    vi.stubEnv("NEXT_PUBLIC_LICENSE_SERVER_URL", "https://license.example.test");
    const open = vi.fn();
    window.Paddle = {
      Initialize: vi.fn(),
      Checkout: { open, close: vi.fn() },
    };
    await renderFreshProduct();
    const pricing = within(document.getElementById("pricing") as HTMLElement);
    const button = await pricing.findByRole("button", {
      name: "Subscribe to AgentTaint Pro · $15.00 USD/month",
    });
    await waitFor(() => expect(button).toBeEnabled());
    fireEvent.click(button);
    expect(open).toHaveBeenCalledWith({
      items: [{ priceId: "pri_01m7r7zmmk1g29rp2y6t6px3mq", quantity: 1 }],
      settings: { successUrl: `${window.location.origin}/pricing/success/` },
    });
    expect(pricing.getByText(/merchant of record/i)).toBeInTheDocument();
    expect(pricing.getByText(/14-day refund/i)).toBeInTheDocument();
    expect(pricing.queryByRole("link", { name: "Request AgentTaint Pro" })).toBeNull();
    expect(pricing.queryByText(/arranged by email for now/i)).toBeNull();
  });
});
