import { claimLicense, type ClaimedLicense } from "@/lib/api";

/** Paddle ids and the claim route accept this alphabet only (8-64 characters). */
const TRANSACTION_ID = /^[A-Za-z0-9_-]{8,64}$/;

/**
 * Checkout redirects carry the transaction id as `_ptxn` (Paddle's own redirect)
 * or `transaction_id` (our overlay hand-off). Returns null when neither is usable.
 */
export function transactionIdFromSearch(search: string): string | null {
  const params = new URLSearchParams(search);
  for (const name of ["transaction_id", "_ptxn"]) {
    const value = (params.get(name) || "").trim();
    if (TRANSACTION_ID.test(value)) return value;
  }
  return null;
}

/** Waits between attempts: the Paddle webhook that creates the key can lag the redirect. */
export const CLAIM_DELAYS_MS = [1500, 2500, 4000, 6000, 8000, 10000, 12000];
const MAX_CONSECUTIVE_ERRORS = 3;

export type ClaimOutcome =
  | { kind: "ok"; license: ClaimedLicense }
  | { kind: "pending" }
  | { kind: "error"; message: string }
  | { kind: "cancelled" };

type Options = {
  delays?: number[];
  sleep?: (ms: number) => Promise<void>;
  cancelled?: () => boolean;
  onWait?: (attempt: number) => void;
};

const realSleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/** Poll the claim route until the key exists, the budget runs out, or the server keeps failing. */
export async function claimWithRetries(
  transactionId: string,
  { delays = CLAIM_DELAYS_MS, sleep = realSleep, cancelled = () => false, onWait }: Options = {},
): Promise<ClaimOutcome> {
  let errors = 0;
  let lastError = "";
  for (let attempt = 0; attempt <= delays.length; attempt++) {
    if (cancelled()) return { kind: "cancelled" };
    let waitMs = delays[attempt] ?? 0;
    try {
      const result = await claimLicense(transactionId);
      if (result.kind === "ok") return { kind: "ok", license: result.license };
      errors = 0;
      // Rate limited: the budget is 10 per minute, so back off harder than for a missing key.
      if (result.kind === "limited") waitMs = Math.max(waitMs, 8000);
    } catch (err) {
      errors += 1;
      lastError = err instanceof Error ? err.message : String(err);
      if (errors >= MAX_CONSECUTIVE_ERRORS) return { kind: "error", message: lastError };
    }
    if (attempt === delays.length) break;
    onWait?.(attempt + 1);
    await sleep(waitMs);
  }
  return lastError && errors > 0 ? { kind: "error", message: lastError } : { kind: "pending" };
}
