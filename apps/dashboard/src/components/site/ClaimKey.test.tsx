import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mockApi } from "@/test/mockApi";
import { ClaimKey } from "./ClaimKey";

vi.mock("@/lib/site", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/site")>()),
  LICENSE_SERVER_URL: "https://license.example.test",
}));


const KEY = "ATP1.eyJsaWQiOiJsaWNfMSJ9.c2lnbmF0dXJl";
const LICENSE = { key: KEY, lid: "lic_1", expires_at: "2027-01-10T00:00:00+00:00" };

function visit(search: string) {
  window.history.replaceState(null, "", `/pricing/success/${search}`);
}

beforeEach(() => vi.useFakeTimers({ shouldAdvanceTime: true }));
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
  window.history.replaceState(null, "", "/");
});

describe("Pricing success page", () => {
  it("explains a link without a payment reference", async () => {
    visit("");
    const api = mockApi({});
    render(<ClaimKey />);
    expect(await screen.findByText("No payment found in this link")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Back to pricing" })).toHaveAttribute("href", "/pricing");
    expect(api).not.toHaveBeenCalled();
  });

  it("shows a loading state, then the key once with copy and the activate command", async () => {
    visit("?_ptxn=txn_01hxyz1234567890");
    let calls = 0;
    mockApi({ "/license/claim": () => (++calls < 2 ? { status: 404 } : { body: LICENSE }) });
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.assign(navigator, { clipboard: { writeText } });

    render(<ClaimKey />);
    expect(screen.getByRole("status")).toHaveTextContent("Confirming your payment");

    await act(async () => {
      await vi.advanceTimersByTimeAsync(2000);
    });
    expect(await screen.findByRole("heading", { name: "Your AgentTaint Pro key" })).toBeInTheDocument();
    expect(screen.getByTestId("license-key")).toHaveTextContent(KEY);
    expect(screen.getByText(/shows the key once/)).toBeInTheDocument();
    expect(screen.getByText("agenttaint license activate <key>")).toBeInTheDocument();
    expect(screen.getByText(/10 January 2027/)).toBeInTheDocument();
    // The transaction id is gone from the address bar, so a reload cannot show the key again.
    expect(window.location.search).toBe("");

    const copyButtons = screen.getAllByRole("button", { name: /Copy/ });
    await act(async () => {
      fireEvent.click(copyButtons[0]);
    });
    expect(writeText).toHaveBeenLastCalledWith(KEY);
    await act(async () => {
      fireEvent.click(copyButtons[1]);
    });
    expect(writeText).toHaveBeenLastCalledWith(`agenttaint license activate ${KEY}`);
  });

  it("says still processing when the webhook has not arrived, and can check again", async () => {
    visit("?transaction_id=txn_01hxyz1234567890");
    let ready = false;
    const api = mockApi({ "/license/claim": () => (ready ? { body: LICENSE } : { status: 404 }) });
    render(<ClaimKey />);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(60_000);
    });
    expect(await screen.findByRole("heading", { name: "Still processing" })).toBeInTheDocument();
    expect(screen.getByText(/do not need to pay again/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Email us your receipt" })).toHaveAttribute(
      "href",
      expect.stringContaining("mailto:"),
    );
    expect(screen.queryByTestId("license-key")).toBeNull();
    const before = api.mock.calls.length;

    ready = true;
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Check again" }));
    });
    expect(await screen.findByTestId("license-key")).toHaveTextContent(KEY);
    expect(api.mock.calls.length).toBeGreaterThan(before);
  });

  it("shows the error and a retry when the license server fails", async () => {
    visit("?_ptxn=txn_01hxyz1234567890");
    mockApi({ "/license/claim": { status: 503, text: "billing is not enabled" } });
    render(<ClaimKey />);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(10_000);
    });
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Could not fetch your key");
    expect(alert).toHaveTextContent("503");
    expect(screen.getByRole("button", { name: "Try again" })).toBeInTheDocument();
  });
});
