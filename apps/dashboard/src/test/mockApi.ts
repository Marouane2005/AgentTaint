import { vi } from "vitest";

export type Reply = { status?: number; body?: unknown; text?: string };
type Handler = Reply | ((url: string, init?: RequestInit) => Reply);

/**
 * Stub `fetch` with routes keyed by a URL substring (first match wins).
 * Unknown URLs answer 404 so a missing route fails loudly in assertions.
 */
export function mockApi(routes: Record<string, Handler>) {
  const mock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    for (const [needle, handler] of Object.entries(routes)) {
      if (!url.includes(needle)) continue;
      const reply = typeof handler === "function" ? handler(url, init) : handler;
      const body = reply.text ?? JSON.stringify(reply.body ?? {});
      return new Response(body, { status: reply.status ?? 200 });
    }
    return new Response("{}", { status: 404 });
  });
  vi.stubGlobal("fetch", mock);
  return mock;
}

export const HEALTH = { status: "ok", demo_mode: false };

export function decision(i: number, over: Record<string, unknown> = {}) {
  return {
    call_id: `call-${i}`,
    agent_id: "agent-1",
    tool: i % 2 ? "email.send" : "files.read",
    risk_tier: i % 2 ? "HIGH" : "LOW",
    provenance_status: "UNKNOWN",
    decision: i % 2 ? "BLOCK" : "ALLOW",
    policy_id: "cedar.default",
    created_at: `2026-12-0${1 + (i % 5)}T10:00:00Z`,
    latency_ms: 3,
    explanation: `explanation ${i}`,
    ...over,
  };
}
