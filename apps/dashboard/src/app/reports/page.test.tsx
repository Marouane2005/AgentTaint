import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { mockApi } from "@/test/mockApi";
import ReportsPage from "./page";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function report(period: "week" | "month", demo = false, empty = false) {
  const days = period === "week" ? 7 : 30;
  return {
    demo,
    period,
    start: "2026-11-29",
    end: "2026-12-05",
    generated_at: "2026-12-05T10:00:00+00:00",
    truncated: false,
    totals: empty
      ? { decisions: 0, allowed: 0, confirmed: 0, blocked: 0 }
      : { decisions: period === "week" ? 40 : 160, allowed: 30, confirmed: 6, blocked: 4 },
    top_risky_tools: empty ? [] : [{ tool: "email.send", calls: 12, blocked: 4, confirmed: 3, high_risk_calls: 7 }],
    untrusted_trend: Array.from({ length: days }, (_, i) => ({
      date: `2026-11-${String(i + 1).padStart(2, "0")}`,
      decisions: empty ? 0 : i + 1,
      untrusted: empty ? 0 : i % 3,
      blocked: 0,
      confirmed: 0,
    })),
    policy_changes: empty ? [] : [{ name: "default", version: 2, action: "activated", author: "demo", note: "Tighten", at: "2026-12-03T08:00:00+00:00" }],
    definitions: { untrusted: "decisions where an argument traced back to an untrusted span" },
  };
}

describe("Reports page", () => {
  it("shows the numbers and charts, and switches between week and month", async () => {
    const api = mockApi({
      "/api/v1/pro/reports": (url) => ({ body: report(url.includes("period=month") ? "month" : "week") }),
    });
    render(<ReportsPage />);
    const decisions = (await screen.findByText("Decisions", { selector: ".kpi-label" })).parentElement as HTMLElement;
    expect(decisions).toHaveTextContent("40");
    expect(screen.getByText("Blocked", { selector: ".kpi-label" }).parentElement).toHaveTextContent("4");
    expect(screen.getByRole("img", { name: /Decisions per day/ })).toBeInTheDocument();
    expect(screen.getByRole("img", { name: "Risk tier mix" })).toBeInTheDocument();
    const tools = screen.getByRole("region", { name: "Top risky tools table" });
    expect(within(tools).getByText("email.send")).toBeInTheDocument();
    expect(screen.getByRole("region", { name: "Policy changes" })).toHaveTextContent("default v2 activated by demo");

    fireEvent.click(screen.getByRole("button", { name: "Month" }));
    await waitFor(() => expect(screen.getByText("Decisions", { selector: ".kpi-label" }).parentElement).toHaveTextContent("160"));
    expect(String(api.mock.calls.at(-1)?.[0])).toContain("period=month");
    expect(screen.getByRole("button", { name: "Month" })).toHaveAttribute("aria-pressed", "true");
  });

  it("downloads Markdown and CSV from the same route", async () => {
    const api = mockApi({
      "format=md": { text: "# report\n" },
      "format=csv": { text: "section,key\n" },
      "/api/v1/pro/reports": { body: report("week") },
    });
    Object.assign(URL, { createObjectURL: vi.fn(() => "blob:x"), revokeObjectURL: vi.fn() });
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    render(<ReportsPage />);
    await screen.findByText("Decisions", { selector: ".kpi-label" });
    fireEvent.click(screen.getByRole("button", { name: /Markdown/ }));
    await waitFor(() => expect(click).toHaveBeenCalledTimes(1));
    fireEvent.click(screen.getByRole("button", { name: /CSV/ }));
    await waitFor(() => expect(click).toHaveBeenCalledTimes(2));
    const urls = api.mock.calls.map((c) => String(c[0]));
    expect(urls.some((u) => u.includes("period=week&format=md"))).toBe(true);
    expect(urls.some((u) => u.includes("period=week&format=csv"))).toBe(true);
    click.mockRestore();
  });

  it("has designed empty states and a demo note", async () => {
    mockApi({ "/api/v1/pro/reports": { body: report("week", true, true) } });
    render(<ReportsPage />);
    expect(await screen.findByRole("note")).toHaveTextContent("seeded demo session");
    expect(screen.getByText("No decisions in this period.")).toBeInTheDocument();
    expect(screen.getByText("Nothing risky happened in this period.")).toBeInTheDocument();
    expect(screen.getByText("No policy was saved or activated in this period.")).toBeInTheDocument();
  });
});
