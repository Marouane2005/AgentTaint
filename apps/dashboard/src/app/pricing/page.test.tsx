import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

afterEach(() => {
  cleanup();
  vi.unstubAllEnvs();
  vi.resetModules();
  delete window.Paddle;
  document.head.querySelectorAll('script[src*="paddle"]').forEach((node) => node.remove());
});

async function renderPricing() {
  vi.resetModules();
  const { default: Page } = await import("./page");
  return render(<Page />);
}

describe("Pricing page", () => {
  it("compares Free and Pro in a table with the specific rows", async () => {
    await renderPricing();
    const table = screen.getByRole("table", { name: /Features in Free and in AgentTaint Pro/ });
    const rows = within(table).getAllByRole("row");
    const byFeature = new Map(
      rows
        .map((row) => {
          const head = within(row).queryByRole("rowheader");
          return head ? ([head.firstChild?.textContent ?? "", row] as const) : null;
        })
        .filter((x): x is readonly [string, HTMLElement] => x !== null),
    );
    expect([...byFeature.keys()]).toEqual([
      "Proxy and enforcement",
      "Local dashboard",
      "Decision history search and export",
      "Policy versioning and rollback",
      "Team reports",
      "Offline license key",
      "Priority email support",
    ]);
    const included = (feature: string) =>
      within(byFeature.get(feature) as HTMLElement)
        .getAllByRole("cell")
        .map((cell) => /^Included/.test(cell.textContent ?? ""));
    // [Free, Pro]
    expect(included("Proxy and enforcement")).toEqual([true, true]);
    expect(included("Local dashboard")).toEqual([true, true]);
    for (const feature of [
      "Decision history search and export",
      "Policy versioning and rollback",
      "Team reports",
      "Offline license key",
      "Priority email support",
    ]) {
      expect(included(feature)).toEqual([false, true]);
    }
    expect(within(table).getByRole("columnheader", { name: "Free" })).toBeInTheDocument();
    expect(within(table).getByRole("columnheader", { name: "Pro" })).toBeInTheDocument();
  });

  it("states the price and the Apache-2.0 free core", async () => {
    await renderPricing();
    expect(screen.getByText("$15.00")).toBeInTheDocument();
    expect(screen.getByText(/USD per month, per workspace/)).toBeInTheDocument();
    expect(screen.getAllByText(/Apache-2\.0/).length).toBeGreaterThan(0);
  });

  it("answers the FAQ and links the refund and terms pages", async () => {
    await renderPricing();
    const faq = within(screen.getByRole("heading", { name: "Questions" }).closest("section") as HTMLElement);
    expect(faq.getByText("Does it work offline?")).toBeInTheDocument();
    expect(faq.getByText(/signed text string/)).toBeInTheDocument();
    expect(faq.getByText("What happens if I cancel?")).toBeInTheDocument();
    expect(faq.getByText(/plus 14 days/)).toBeInTheDocument();
    expect(faq.getByText(/Enforcement never\s+weakens/)).toBeInTheDocument();
    expect(faq.getByText(/Paddle is the merchant of record/)).toBeInTheDocument();
    expect(faq.getByRole("link", { name: "Refund Policy" })).toHaveAttribute("href", "/refunds");
    expect(faq.getByRole("link", { name: "Terms" })).toHaveAttribute("href", "/terms");
  });

  it("falls back to the waitlist without a Paddle client token", async () => {
    await renderPricing();
    expect(screen.getAllByRole("button", { name: "Join waitlist" }).length).toBe(1);
    expect(screen.queryByRole("button", { name: /Subscribe/ })).toBeNull();
    // Header nav and footer both link here.
    const links = screen.getAllByRole("link", { name: "Pricing" });
    expect(links.length).toBe(2);
    for (const link of links) expect(link).toHaveAttribute("href", "/pricing");
  });

  it.each(["", "false", "TRUE"])("keeps checkout closed when the flag is %j", async (flag) => {
    vi.stubEnv("NEXT_PUBLIC_PADDLE_CLIENT_TOKEN", "live_test_token");
    vi.stubEnv("NEXT_PUBLIC_PADDLE_CHECKOUT_ENABLED", flag);
    await renderPricing();
    expect(screen.getByRole("link", { name: "Request AgentTaint Pro" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Subscribe/ })).toBeNull();
    expect(document.querySelector('script[src*="paddle"]')).toBeNull();
  });

  it("keeps checkout closed without a license server, even when the flag is true", async () => {
    vi.stubEnv("NEXT_PUBLIC_PADDLE_CLIENT_TOKEN", "live_test_token");
    vi.stubEnv("NEXT_PUBLIC_PADDLE_CHECKOUT_ENABLED", "true");
    vi.stubEnv("NEXT_PUBLIC_LICENSE_SERVER_URL", "");
    await renderPricing();
    expect(screen.getByRole("link", { name: "Request AgentTaint Pro" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Subscribe/ })).toBeNull();
    expect(document.querySelector('script[src*="paddle"]')).toBeNull();
  });

  it("opens Paddle with a success URL when the flag is true", async () => {
    vi.stubEnv("NEXT_PUBLIC_PADDLE_CLIENT_TOKEN", "live_test_token");
    vi.stubEnv("NEXT_PUBLIC_PADDLE_CHECKOUT_ENABLED", "true");
    vi.stubEnv("NEXT_PUBLIC_LICENSE_SERVER_URL", "https://license.example.test");
    const open = vi.fn();
    window.Paddle = { Initialize: vi.fn(), Checkout: { open, close: vi.fn() } };
    await renderPricing();
    const button = await screen.findByRole("button", {
      name: "Subscribe to AgentTaint Pro · $15.00 USD/month",
    });
    await waitFor(() => expect(button).toBeEnabled());
    fireEvent.click(button);
    expect(open).toHaveBeenCalledWith({
      items: [{ priceId: "pri_01m7r7zmmk1g29rp2y6t6px3mq", quantity: 1 }],
      settings: { successUrl: `${window.location.origin}/pricing/success/` },
    });
  });
});
