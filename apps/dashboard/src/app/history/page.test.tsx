import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { decision, mockApi } from "@/test/mockApi";
import HistoryPage from "./page";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const page = (ids: number[], next: string | null, total = 51, demo = false) => ({
  body: { demo, items: ids.map((i) => decision(i)), total, limit: 50, next_cursor: next },
});

describe("History page", () => {
  it("sends filters and pages with the cursor, newest first", async () => {
    const api = mockApi({
      "/api/v1/pro/history": (url) =>
        url.includes("cursor=abc") ? page([3], null) : page([1, 2], "abc"),
    });
    render(<HistoryPage />);
    expect(await screen.findByText("1–2 of 51")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Newer" })).toBeDisabled();

    fireEvent.change(screen.getByLabelText("Verdict"), { target: { value: "BLOCK" } });
    fireEvent.change(screen.getByLabelText("Tool"), { target: { value: "email.send" } });
    fireEvent.change(screen.getByLabelText("Search"), { target: { value: "contract" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply filters" }));
    await waitFor(() => {
      const urls = api.mock.calls.map((c) => String(c[0]));
      expect(urls.some((u) => u.includes("verdict=BLOCK") && u.includes("tool=email.send") && u.includes("q=contract"))).toBe(true);
    });

    fireEvent.click(await screen.findByRole("button", { name: "Older" }));
    expect(await screen.findByText("51–51 of 51")).toBeInTheDocument();
    expect(String(api.mock.calls.at(-1)?.[0])).toContain("cursor=abc");
    expect(screen.getByRole("button", { name: "Older" })).toBeDisabled();

    fireEvent.click(screen.getByRole("button", { name: "Newer" }));
    expect(await screen.findByText("1–2 of 51")).toBeInTheDocument();
  });

  it("treats the To date as inclusive of the whole UTC day", async () => {
    const api = mockApi({ "/api/v1/pro/history": page([1], null, 1) });
    render(<HistoryPage />);
    await screen.findByText("1–1 of 1");
    fireEvent.change(screen.getByLabelText("From (UTC)"), { target: { value: "2026-12-30" } });
    fireEvent.change(screen.getByLabelText("To (UTC)"), { target: { value: "2026-12-31" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply filters" }));
    await waitFor(() => {
      const urls = api.mock.calls.map((c) => decodeURIComponent(String(c[0])));
      expect(
        urls.some(
          (u) => u.includes("since=2026-12-30T00:00:00Z") && u.includes("until=2027-01-01T00:00:00Z"),
        ),
      ).toBe(true);
    });
  });

  it("shows a filtered empty state with a way back", async () => {
    mockApi({ "/api/v1/pro/history": { body: { demo: false, items: [], total: 0, limit: 50, next_cursor: null } } });
    render(<HistoryPage />);
    expect(await screen.findByText(/No decisions recorded yet/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Risk"), { target: { value: "HIGH" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply filters" }));
    expect(await screen.findByText(/No decision matches these filters/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Clear" }));
    expect(await screen.findByText(/No decisions recorded yet/)).toBeInTheDocument();
  });

  it("exports the filtered rows as CSV through the export route", async () => {
    const api = mockApi({
      "/history/export": { text: "created_at,call_id\n" },
      "/api/v1/pro/history": page([1], null, 1),
    });
    const createObjectURL = vi.fn(() => "blob:x");
    Object.assign(URL, { createObjectURL, revokeObjectURL: vi.fn() });
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    render(<HistoryPage />);
    await screen.findByText("1–1 of 1");
    fireEvent.change(screen.getByLabelText("Verdict"), { target: { value: "ALLOW" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply filters" }));
    await waitFor(() => expect(String(api.mock.calls.at(-1)?.[0])).toContain("verdict=ALLOW"));
    await screen.findByText("1–1 of 1");
    fireEvent.click(screen.getByRole("button", { name: /Export CSV/ }));
    await waitFor(() => expect(click).toHaveBeenCalled());
    const exportUrl = api.mock.calls.map((c) => String(c[0])).find((u) => u.includes("/history/export"));
    expect(exportUrl).toContain("format=csv");
    expect(exportUrl).toContain("verdict=ALLOW");
    expect(exportUrl).not.toContain("cursor");
    click.mockRestore();
  });

  it("shows the reason for a selected row and a read-only note for demo data", async () => {
    mockApi({
      "/api/v1/pro/history": {
        body: {
          demo: true,
          items: [decision(1, { reason: "argument to traced to untrusted span", reasons: [] })],
          total: 1,
          limit: 50,
          next_cursor: null,
        },
      },
    });
    render(<HistoryPage />);
    expect(await screen.findByRole("note")).toHaveTextContent("seeded demo session");
    fireEvent.click(screen.getByText("email.send"));
    const detail = screen.getByRole("region", { name: "Decision detail" });
    expect(within(detail).getByText("explanation 1")).toBeInTheDocument();
    expect(within(detail).getByLabelText("Why this decision")).toHaveTextContent("untrusted span");
  });
});
