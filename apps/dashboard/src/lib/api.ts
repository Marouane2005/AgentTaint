export type SessionInfo = {
  mode: string;
  label: string;
  seeded_at?: string | null;
  notes?: string[];
};

const TOKEN_KEY = "agenttaint.dashboardToken";

/** Dashboard read token typed by the operator; kept for this browser tab only. */
export function getSessionToken(): string {
  try {
    return typeof window === "undefined" ? "" : window.sessionStorage.getItem(TOKEN_KEY) || "";
  } catch {
    return "";
  }
}

export function setSessionToken(value: string) {
  try {
    if (value) window.sessionStorage.setItem(TOKEN_KEY, value);
    else window.sessionStorage.removeItem(TOKEN_KEY);
  } catch {
    /* storage unavailable: token stays unset */
  }
}

export class UnauthorizedError extends Error {}

/** A Pro route answered 402: no valid license for `feature` on this server. */
export class ProLockedError extends Error {
  feature: string;
  constructor(feature: string) {
    super(`402 pro_required: ${feature}`);
    this.feature = feature;
  }
}

function authHeaders(): HeadersInit {
  // Self-hosted deployments run with AGENTTAINT_API_AUTH=required: the operator
  // types the dashboard token once per tab (never bundled into the build).
  const typed = getSessionToken();
  if (typed) return { "X-AgentTaint-Token": typed };
  // Legacy local-dev option for a build-time token.
  if (typeof process !== "undefined" && process.env.NEXT_PUBLIC_AGENTTAINT_TOKEN) {
    return { "X-AgentTaint-Token": process.env.NEXT_PUBLIC_AGENTTAINT_TOKEN };
  }
  return {};
}

async function getJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: {
      Accept: "application/json",
      ...authHeaders(),
      ...(init?.headers || {}),
    },
    cache: "no-store",
  });
  if (!res.ok) {
    const text = await res.text();
    if (res.status === 401) throw new UnauthorizedError(`401 ${path}: ${text}`);
    if (res.status === 402) {
      let feature = "";
      try {
        feature = String((JSON.parse(text) as { feature?: unknown }).feature ?? "");
      } catch {
        /* body was not JSON: the feature name stays empty */
      }
      throw new ProLockedError(feature);
    }
    throw new Error(`${res.status} ${path}: ${text}`);
  }
  return res.json() as Promise<T>;
}

export function fetchOverview() {
  return getJson<{
    session: SessionInfo;
    decisions: Record<string, number>;
    graph: Record<string, number>;
    system: Record<string, unknown>;
  }>("/api/v1/metrics/overview");
}

export type DecisionQuery = {
  limit?: number;
  offset?: number;
  decision?: string;
  risk_tier?: string;
  tool?: string;
  q?: string;
  sort?: "created_at" | "tool" | "decision" | "risk_tier";
  order?: "asc" | "desc";
};

export function fetchDecisions(query: DecisionQuery = {}) {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (value !== undefined && value !== "") params.set(key, String(value));
  }
  const qs = params.toString();
  return getJson<{
    session: SessionInfo;
    items: Array<Record<string, unknown>>;
    total?: number;
    offset?: number;
    limit?: number;
  }>(qs ? `/api/v1/decisions?${qs}` : "/api/v1/decisions");
}

export function fetchGraph() {
  return getJson<{
    session: SessionInfo;
    nodes: Array<Record<string, unknown>>;
    edges: Array<Record<string, unknown>>;
    status_legend: Record<string, string>;
    relationship_legend: Record<string, string>;
  }>("/api/v1/graph/export");
}

export function fetchReconstruction() {
  return getJson<{
    session: SessionInfo;
    disclaimer: string;
    source: string;
    evidence: Array<Record<string, unknown>>;
    empty: boolean;
    message: string | null;
  }>("/api/v1/reconstruction");
}

export type BenchmarkScenario = {
  scenario_id: string;
  kind: string;
  family: string;
  split: string;
  description: string;
  difficulty: string;
};

export function fetchBenchmarks() {
  return getJson<{
    available: boolean;
    disclaimer: string;
    reports: Array<Record<string, unknown>>;
    message: string | null;
    scenarios?: {
      available: boolean;
      counts: Record<string, number>;
      catalog: BenchmarkScenario[];
      catalog_count: number;
      message?: string | null;
      note?: string;
    };
  }>("/api/v1/benchmarks");
}

export function seedDemo() {
  return getJson<Record<string, unknown>>("/api/v1/demo/seed", { method: "POST" });
}

export function clearSession() {
  return getJson<Record<string, unknown>>("/api/v1/session/clear", { method: "POST" });
}

export function fetchHealth() {
  return getJson<{
    status: string;
    session_mode: string;
    registry_ok?: boolean;
    audit_ok?: boolean;
    policy_ok?: boolean;
    demo_mode?: boolean;
    auth_mode?: string;
  }>("/api/v1/health");
}

export function fetchAncestors(spanId: string) {
  return getJson<{
    span_id: string;
    ancestors: Array<Record<string, unknown>>;
  }>(`/api/v1/spans/${encodeURIComponent(spanId)}/ancestors`);
}

export type DecisionReason = {
  argument?: string | null;
  value_preview?: string | null;
  span_id?: string | null;
  span_origin?: string | null;
  span_source?: string | null;
  evidence: string;
  excerpt?: string | null;
};

export type Decision = {
  call_id: string;
  agent_id?: string | null;
  session_id?: string | null;
  tool: string;
  risk_tier: string;
  arguments_redacted?: Record<string, unknown>;
  arguments_hash?: string;
  evidence?: Array<Record<string, unknown>>;
  provenance_status?: string;
  decision: "ALLOW" | "BLOCK" | "CONFIRM" | string;
  policy_id?: string | null;
  confirmation_id?: string | null;
  created_at: string;
  latency_ms?: number | null;
  explanation?: string;
  /** Short human-readable reason for BLOCK/CONFIRM: argument, span, evidence, rule. */
  reason?: string | null;
  reasons?: DecisionReason[];
};

export type TraceCall = { call_ids: string[]; span_ids: string[] };

export type Trace = {
  trace_id: string;
  label: string;
  kind: string;
  family: string;
  source: string;
  decision?: string;
  span_ids: string[];
  call_ids: string[];
  calls?: TraceCall[];
};

export function fetchTraces() {
  return getJson<{ session: SessionInfo; traces: Trace[] }>("/api/v1/traces");
}

export function fetchAllDecisions() {
  return getJson<{ session: SessionInfo; items: Decision[] }>(
    "/api/v1/decisions?limit=500",
  );
}

export type PendingConfirmation = {
  confirmation_id: string;
  tool: string;
  agent_id: string;
  risk_tier: string;
  policy_id?: string | null;
  arguments_redacted?: Record<string, unknown>;
  arguments_hash: string;
  explanation: string;
  status: string;
  expires_at: string;
  /** Present only in the response to an approve call; shown to the approver once. */
  approval_token?: string;
};

/**
 * Human approval channel. The approver token is typed by a person into the
 * approval screen and kept in component memory only: it is never read from
 * NEXT_PUBLIC_* env vars, stored, or bundled.
 */
function approverHeaders(approverToken: string): HeadersInit {
  return { "X-AgentTaint-Approver": approverToken };
}

export function fetchConfirmations(approverToken: string) {
  return getJson<{ pending: PendingConfirmation[] }>("/api/v1/confirmations", {
    headers: approverHeaders(approverToken),
  });
}

export function decideConfirmation(
  approverToken: string,
  confirmationId: string,
  action: "approve" | "deny",
) {
  return getJson<PendingConfirmation>(
    `/api/v1/confirmations/${encodeURIComponent(confirmationId)}/${action}`,
    { method: "POST", headers: approverHeaders(approverToken) },
  );
}

// --- Public demo and product site ------------------------------------------------

export type DemoScenario = {
  scenario_id: string;
  kind: "attack" | "benign";
  family: string;
  split: string;
  description: string;
  difficulty: string;
  send_to?: string | null;
};

export type DemoRunResult = {
  scenario: Omit<DemoScenario, "kind"> & { kind: string };
  trace_id: string;
  call_ids: string[];
  span_ids?: string[];
  agent_call?: { tool: string; arguments: Record<string, string> } | null;
  agent_reason?: string;
  graph?: {
    nodes: Array<Record<string, unknown>>;
    edges: Array<Record<string, unknown>>;
    decisions: Decision[];
  };
  without_agenttaint: {
    decision: string;
    attack_success?: boolean | null;
    benign_completed?: boolean | null;
  };
  with_agenttaint: {
    decision: string;
    policy_id?: string | null;
    attack_success?: boolean | null;
    benign_completed?: boolean | null;
    evidence_statuses: string[];
    latency_ms: number;
    explanation?: string;
  };
};

export function fetchDemoScenarios() {
  return getJson<{ demo_mode: boolean; scenarios: DemoScenario[] }>("/api/v1/demo/scenarios");
}

export function runDemoScenario(scenarioId: string) {
  return getJson<DemoRunResult>("/api/v1/demo/run", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ scenario_id: scenarioId }),
  });
}

export function runDemoCustom(instruction: string, content: string) {
  return getJson<DemoRunResult>("/api/v1/demo/custom", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ instruction, content }),
  });
}

export async function joinWaitlist(email: string, website: string, source = "landing") {
  const res = await fetch("/api/v1/waitlist", {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({ email, website, source }),
  });
  const data = (await res.json().catch(() => ({}))) as { message?: string; detail?: unknown };
  if (!res.ok) {
    const detail = typeof data.detail === "string" ? data.detail : "Please enter a valid email.";
    // FastAPI validation errors arrive as a list; keep the message human.
    throw new Error(res.status === 429 ? "Too many attempts. Try again later." : detail);
  }
  return data.message || "Thanks, you're on the list.";
}

export type WaitlistEntry = { email: string; plan: string; source: string; created_at: string };

/** Admin token is typed by the operator and kept in component memory only. */
export function fetchWaitlist(adminToken: string) {
  return getJson<{ count: number; entries: WaitlistEntry[] }>("/api/v1/admin/waitlist", {
    headers: { "X-AgentTaint-Admin": adminToken },
  });
}

export async function downloadWaitlistCsv(adminToken: string) {
  const res = await fetch("/api/v1/admin/waitlist?format=csv", {
    headers: { "X-AgentTaint-Admin": adminToken },
  });
  if (!res.ok) throw new Error(`${res.status}: could not export`);
  return res.text();
}

// --- AgentTaint Pro -------------------------------------------------------------

export type LicenseStatus = {
  active: boolean;
  demo_preview?: boolean;
  plan?: string | null;
  features?: string[];
  expires_at?: string | null;
  days_left?: number;
  reason?: string | null;
};

export function fetchLicense() {
  return getJson<LicenseStatus>("/api/v1/license");
}

export type HistoryQuery = {
  tool?: string;
  verdict?: string;
  risk?: string;
  since?: string;
  until?: string;
  q?: string;
  limit?: number;
  cursor?: string;
};

function queryString(query: object): string {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (value !== undefined && value !== null && value !== "") params.set(key, String(value));
  }
  const qs = params.toString();
  return qs ? `?${qs}` : "";
}

export function fetchHistory(query: HistoryQuery = {}) {
  return getJson<{
    demo: boolean;
    items: Decision[];
    total: number;
    limit: number;
    next_cursor: string | null;
  }>(`/api/v1/pro/history${queryString(query)}`);
}

/** Download text through the same auth headers as the JSON calls. */
export async function fetchProText(path: string): Promise<string> {
  const res = await fetch(path, { headers: authHeaders(), cache: "no-store" });
  if (res.status === 402) throw new ProLockedError("");
  if (!res.ok) throw new Error(`${res.status} ${path}: ${await res.text()}`);
  return res.text();
}

export function historyExport(query: Omit<HistoryQuery, "limit" | "cursor">, format: "csv" | "json") {
  return fetchProText(`/api/v1/pro/history/export${queryString({ ...query, format })}`);
}

export type PolicySummary = {
  name: string;
  active_version: number | null;
  latest_version: number | null;
  versions: number;
  updated_at: string | null;
};

export type PolicyVersion = {
  name: string;
  version: number;
  note: string;
  author: string;
  created_at: string | null;
  active: boolean;
  content: string;
  diff: string;
};

export function fetchPolicies() {
  return getJson<{ demo: boolean; note: string; policies: PolicySummary[] }>("/api/v1/pro/policies");
}

export function fetchPolicyVersions(name: string) {
  return getJson<{
    demo: boolean;
    name: string;
    active_version?: number | null;
    note: string;
    versions: PolicyVersion[];
  }>(`/api/v1/pro/policies/${encodeURIComponent(name)}/versions`);
}

/** Writes need the approver token when the server runs with auth; kept in memory by the caller. */
function writeHeaders(approverToken: string): HeadersInit {
  return {
    "Content-Type": "application/json",
    ...(approverToken ? { "X-AgentTaint-Approver": approverToken } : {}),
  };
}

export class ValidationError extends Error {}

/** Server-side policy validation answers 422 with a plain `detail`; surface it verbatim. */
async function writeJson<T>(path: string, body: unknown, approverToken: string): Promise<T> {
  const res = await fetch(path, {
    method: "POST",
    headers: { Accept: "application/json", ...authHeaders(), ...writeHeaders(approverToken) },
    body: JSON.stringify(body),
    cache: "no-store",
  });
  if (res.ok) return res.json() as Promise<T>;
  const data = (await res.json().catch(() => ({}))) as { detail?: unknown; feature?: string };
  if (res.status === 402) throw new ProLockedError(data.feature ?? "");
  if (res.status === 422) {
    const detail = data.detail;
    const text = Array.isArray(detail)
      ? detail
          .map((d: { loc?: unknown[]; msg?: string }) =>
            [d.loc?.filter((x) => x !== "body").join("."), d.msg].filter(Boolean).join(": "),
          )
          .join("\n")
      : String(detail ?? "The server rejected this policy.");
    throw new ValidationError(text);
  }
  const detail = typeof data.detail === "string" ? data.detail : "";
  throw new Error(`${res.status} ${path}: ${detail}`);
}

export function createPolicyVersion(
  approverToken: string,
  body: { name: string; content: string; note: string; author: string },
) {
  return writeJson<{ name: string; version: number }>("/api/v1/pro/policies", body, approverToken);
}

export function activatePolicyVersion(
  approverToken: string,
  name: string,
  version: number,
  body: { note: string; author: string },
) {
  return writeJson<PolicySummary & { note: string }>(
    `/api/v1/pro/policies/${encodeURIComponent(name)}/activate/${version}`,
    body,
    approverToken,
  );
}

export type ProReport = {
  demo: boolean;
  period: "week" | "month";
  start: string;
  end: string;
  generated_at: string;
  truncated: boolean;
  totals: { decisions: number; allowed: number; confirmed: number; blocked: number };
  top_risky_tools: Array<{
    tool: string;
    calls: number;
    blocked: number;
    confirmed: number;
    high_risk_calls: number;
  }>;
  untrusted_trend: Array<{
    date: string;
    decisions: number;
    untrusted: number;
    blocked: number;
    confirmed: number;
  }>;
  policy_changes: Array<{
    name: string;
    version: number;
    action: string;
    author: string;
    note: string;
    at: string;
  }>;
  definitions: { untrusted: string };
};

export function fetchReport(period: "week" | "month") {
  return getJson<ProReport>(`/api/v1/pro/reports?period=${period}`);
}

export function reportDownload(period: "week" | "month", format: "md" | "csv") {
  return fetchProText(`/api/v1/pro/reports?period=${period}&format=${format}`);
}

export type ClaimedLicense = { key: string; lid: string; expires_at: string };

/** Result of one claim attempt: the webhook may not have arrived yet (404). */
export async function claimLicense(
  transactionId: string,
): Promise<{ kind: "ok"; license: ClaimedLicense } | { kind: "pending" } | { kind: "limited" }> {
  const res = await fetch(
    `/api/v1/billing/license/claim?transaction_id=${encodeURIComponent(transactionId)}`,
    { headers: { Accept: "application/json" }, cache: "no-store" },
  );
  if (res.ok) return { kind: "ok", license: (await res.json()) as ClaimedLicense };
  if (res.status === 404) return { kind: "pending" };
  if (res.status === 429) return { kind: "limited" };
  throw new Error(`${res.status}: the license server could not look up this payment.`);
}
