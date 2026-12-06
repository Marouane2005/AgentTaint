import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { mockApi } from "@/test/mockApi";
import LicensePage from "./page";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("License page", () => {
  it("shows the active plan, expiry and unlocked features without any key", async () => {
    mockApi({
      "/api/v1/license": {
        body: {
          active: true,
          plan: "pro",
          features: ["history", "policies", "reports", "support"],
          expires_at: "2027-01-10T00:00:00+00:00",
          days_left: 36,
          reason: null,
        },
      },
    });
    const { container } = render(<LicensePage />);
    expect(await screen.findByRole("heading", { name: "AgentTaint Pro is active" })).toBeInTheDocument();
    expect(screen.getByText(/36 days left/)).toBeInTheDocument();
    expect(screen.getAllByText("Unlocked")).toHaveLength(4);
    expect(screen.queryByText("Locked")).toBeNull();
    expect(screen.queryByText(/Expires soon/)).toBeNull();
    expect(screen.queryByRole("heading", { name: "Activate a key" })).toBeNull();
    expect(container.textContent).not.toMatch(/ATP1\./);
  });

  it("warns when the key is about to expire", async () => {
    mockApi({
      "/api/v1/license": {
        body: { active: true, plan: "pro", features: ["history"], expires_at: "2026-12-08T00:00:00+00:00", days_left: 1 },
      },
    });
    render(<LicensePage />);
    expect(await screen.findByText(/1 day left/)).toBeInTheDocument();
    expect(screen.getByText("Expires soon.")).toBeInTheDocument();
    expect(screen.getAllByText("Locked").length).toBe(3);
  });

  it("explains an inactive license and shows how to activate a key", async () => {
    mockApi({
      "/api/v1/license": {
        body: { active: false, plan: null, features: [], expires_at: null, days_left: 0, reason: "expired" },
      },
    });
    render(<LicensePage />);
    expect(await screen.findByRole("heading", { name: "No active license" })).toBeInTheDocument();
    expect(screen.getByText("The license key has expired.")).toBeInTheDocument();
    expect(screen.getAllByText("Locked")).toHaveLength(4);
    const section = screen.getByRole("heading", { name: "Activate a key" }).closest("section") as HTMLElement;
    expect(section.textContent).toContain("agenttaint license activate <key>");
    expect(screen.getByRole("link", { name: "See AgentTaint Pro" })).toHaveAttribute("href", "/pricing");
  });

  it("is a read-only note in the public demo", async () => {
    mockApi({ "/api/v1/license": { body: { active: false, demo_preview: true } } });
    render(<LicensePage />);
    expect(await screen.findByRole("heading", { name: "No license in the public demo" })).toBeInTheDocument();
    expect(screen.getByRole("note")).toHaveTextContent("read-only preview");
    expect(screen.queryByRole("heading", { name: "Activate a key" })).toBeNull();
  });

  it("offers a retry when the API cannot be reached", async () => {
    mockApi({ "/api/v1/license": { status: 500, text: "boom" } });
    render(<LicensePage />);
    expect(await screen.findByRole("alert")).toHaveTextContent("500");
    expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument();
  });
});
