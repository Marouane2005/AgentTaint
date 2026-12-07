import { afterEach, describe, expect, it, vi } from "vitest";
import { mockApi } from "@/test/mockApi";
import { claimWithRetries, transactionIdFromSearch } from "./claim";

vi.mock("@/lib/site", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/site")>()),
  LICENSE_SERVER_URL: "https://license.example.test",
}));


afterEach(() => vi.unstubAllGlobals());

const LICENSE = { key: "ATP1.payload.sig", lid: "lic_1", expires_at: "2027-01-10T00:00:00+00:00" };
const noSleep = () => Promise.resolve();

describe("transactionIdFromSearch", () => {
  it.each([
    ["?_ptxn=txn_01hxyz1234567890", "txn_01hxyz1234567890"],
    ["?transaction_id=txn_abcdefgh12", "txn_abcdefgh12"],
    ["?_ptxn=txn_first_one&transaction_id=txn_second_one", "txn_second_one"],
    ["", null],
    ["?_ptxn=short", null],
    ["?_ptxn=txn_01%20bad%2Fid%3Fx", null],
    ["?other=txn_01hxyz1234567890", null],
  ])("reads %j", (search, expected) => {
    expect(transactionIdFromSearch(search)).toBe(expected);
  });
});

describe("claimWithRetries", () => {
  it("waits for the webhook: 404 twice, then the key", async () => {
    let calls = 0;
    const api = mockApi({
      "/license/claim": () => (++calls < 3 ? { status: 404 } : { body: LICENSE }),
    });
    const sleeps: number[] = [];
    const waits: number[] = [];
    const out = await claimWithRetries("txn_01hxyz1234567890", {
      delays: [10, 20, 30],
      sleep: async (ms) => void sleeps.push(ms),
      onWait: (n) => waits.push(n),
    });
    expect(out).toEqual({ kind: "ok", license: LICENSE });
    expect(sleeps).toEqual([10, 20]);
    expect(waits).toEqual([1, 2]);
    expect(api).toHaveBeenCalledTimes(3);
    expect(String(api.mock.calls[0][0])).toBe(
      "https://license.example.test/api/v1/billing/license/claim?transaction_id=txn_01hxyz1234567890",
    );
  });

  it("reports pending once the budget is spent", async () => {
    const api = mockApi({ "/license/claim": { status: 404 } });
    const out = await claimWithRetries("txn_01hxyz1234567890", { delays: [1, 1], sleep: noSleep });
    expect(out).toEqual({ kind: "pending" });
    expect(api).toHaveBeenCalledTimes(3);
  });

  it("backs off harder when rate limited", async () => {
    mockApi({ "/license/claim": { status: 429 } });
    const sleeps: number[] = [];
    const out = await claimWithRetries("txn_01hxyz1234567890", {
      delays: [1, 1],
      sleep: async (ms) => void sleeps.push(ms),
    });
    expect(out).toEqual({ kind: "pending" });
    expect(sleeps.every((ms) => ms >= 8000)).toBe(true);
  });

  it("gives up after repeated server errors instead of spinning", async () => {
    const api = mockApi({ "/license/claim": { status: 503, text: "off" } });
    const out = await claimWithRetries("txn_01hxyz1234567890", { delays: [1, 1, 1, 1, 1], sleep: noSleep });
    expect(out.kind).toBe("error");
    expect(api).toHaveBeenCalledTimes(3);
  });

  it("stops when cancelled", async () => {
    const api = mockApi({ "/license/claim": { status: 404 } });
    const out = await claimWithRetries("txn_01hxyz1234567890", {
      delays: [1, 1],
      sleep: noSleep,
      cancelled: () => true,
    });
    expect(out).toEqual({ kind: "cancelled" });
    expect(api).not.toHaveBeenCalled();
  });
});
