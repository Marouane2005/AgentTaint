import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import HistoryPage from "@/app/history/page";
import PoliciesPage from "@/app/policies/page";
import ReportsPage from "@/app/reports/page";
import { mockApi } from "@/test/mockApi";
import { ProLocked } from "./ProLocked";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const LOCKED = (feature: string) => ({ status: 402, body: { error: "pro_required", feature } });

describe("locked state", () => {
  it.each([
    ["history", HistoryPage, "Decision history is part of AgentTaint Pro", /CSV or JSON/],
    ["policies", PoliciesPage, "Policy versions are part of AgentTaint Pro", /roll back/i],
    ["reports", ReportsPage, "Team reports are part of AgentTaint Pro", /Markdown or CSV/],
  ] as const)("explains %s on a 402 and links to pricing", async (feature, Page, title, detail) => {
    mockApi({ "/api/v1/pro/": LOCKED(feature) });
    render(<Page />);
    expect(await screen.findByRole("heading", { name: title })).toBeInTheDocument();
    expect(screen.getByText(detail)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "See AgentTaint Pro" })).toHaveAttribute("href", "/pricing");
    expect(screen.getByRole("link", { name: "I already have a key" })).toHaveAttribute("href", "/license");
    expect(screen.getByText(/keep enforcing/)).toBeInTheDocument();
    // A locked page is not an error and offers no data controls.
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.queryByRole("button", { name: /Export|Apply|Markdown|Validate/ })).toBeNull();
  });

  it("falls back to a generic explanation for an unknown feature", () => {
    render(<ProLocked feature="" />);
    expect(screen.getByRole("heading", { name: "This feature is part of AgentTaint Pro" })).toBeInTheDocument();
  });

  it("shows a retryable error, not the locked state, for server failures", async () => {
    mockApi({ "/api/v1/pro/history": { status: 500, text: "boom" } });
    render(<HistoryPage />);
    expect(await screen.findByRole("alert")).toHaveTextContent("500");
    expect(screen.queryByText(/is part of AgentTaint Pro/)).toBeNull();
    expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument();
  });
});

describe("Shell nav", () => {
  it("marks the paid pages with Pro and leaves License unmarked", async () => {
    vi.resetModules();
    vi.doMock("next/navigation", () => ({ usePathname: () => "/history" }));
    mockApi({ "/api/v1/health": { body: { status: "ok", demo_mode: false } }, "/api/v1/metrics": { body: {} } });
    const { Shell } = await import("@/components/Shell");
    render(
      <Shell>
        <p>page</p>
      </Shell>,
    );
    const nav = screen.getByRole("navigation", { name: "Main" });
    for (const label of ["History", "Policies", "Reports"]) {
      const link = Array.from(nav.querySelectorAll("a")).find((a) => a.textContent?.includes(label));
      expect(link?.querySelector(".pro-mark")).not.toBeNull();
    }
    const license = Array.from(nav.querySelectorAll("a")).find((a) => a.textContent?.includes("License"));
    expect(license).toHaveAttribute("href", "/license");
    expect(license?.querySelector(".pro-mark")).toBeNull();
    await waitFor(() => expect(screen.getByText("page")).toBeInTheDocument());
    vi.doUnmock("next/navigation");
  });
});
