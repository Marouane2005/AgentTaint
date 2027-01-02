/**
 * The version 1 contracts, in the shape they have as JSON.
 *
 * `readContract` accepts what the Rust types accept and returns what they
 * write: defaults filled in, sets sorted, unknown fields dropped. A message
 * with another major version is refused.
 */

export const CONTRACT_VERSION = "1.11";

/** A message is malformed or of a version this package does not know. */
export class ContractError extends Error {
  override name = "ContractError";
}

type Reader<T> = (value: unknown, where: string) => T;
type Read<R> = R extends Reader<infer T> ? T : never;

const text: Reader<string> = (value, where) => {
  if (typeof value !== "string") throw new ContractError(`${where} is not text`);
  return value;
};

const flag: Reader<boolean> = (value, where) => {
  if (typeof value !== "boolean") throw new ContractError(`${where} is not true or false`);
  return value;
};

const anything: Reader<unknown> = (value) => value;

/**
 * An unsigned number. Above 2^53 JavaScript cannot tell neighbours apart, so
 * such a number is refused rather than changed.
 */
function whole(bits: 8 | 32 | 64): Reader<number> {
  return (value, where) => {
    if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0 || value >= 2 ** bits)
      throw new ContractError(`${where} is not a whole number of ${bits} bits (at most 2^53 - 1)`);
    return value;
  };
}

function oneOf<const T extends string>(...allowed: readonly T[]): Reader<T> & { allowed: readonly T[] } {
  const read: Reader<T> = (value, where) => {
    const found = allowed.find((name) => name === value);
    if (found === undefined) throw new ContractError(`${where}: unknown value ${JSON.stringify(value)}`);
    return found;
  };
  return Object.assign(read, { allowed });
}

function list<T>(item: Reader<T>): Reader<T[]> {
  return (value, where) => {
    if (!Array.isArray(value)) throw new ContractError(`${where} is not a list`);
    return value.map((v, i) => item(v, `${where}[${i}]`));
  };
}

function pair<A, B>(first: Reader<A>, second: Reader<B>): Reader<[A, B]> {
  return (value, where) => {
    if (!Array.isArray(value) || value.length !== 2) throw new ContractError(`${where} is not a pair`);
    return [first(value[0], where), second(value[1], where)];
  };
}

/** A list without duplicates, in the order Rust gives it. */
function set<T extends string>(item: Reader<T>, order: (a: T, b: T) => number): Reader<T[]> {
  return (value, where) => [...new Set(list(item)(value, where))].sort(order);
}

const byBytes = (a: string, b: string) => Buffer.compare(Buffer.from(a), Buffer.from(b));
const ids = set(text, byBytes);

function entries(value: unknown, where: string): [string, unknown][] {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    throw new ContractError(`${where} is not an object`);
  return Object.entries(value);
}

function map<T>(item: Reader<T>): Reader<Record<string, T>> {
  // `fromEntries` keeps a key such as `__proto__` an ordinary one.
  return (value, where) =>
    Object.fromEntries(entries(value, where).map(([k, v]) => [k, item(v, `${where}.${k}`)]));
}

function nullable<T>(inner: Reader<T>): Reader<T | null> {
  return (value, where) => (value === undefined || value === null ? null : inner(value, where));
}

/** A field that is left out if it is absent or null. */
function omitted<T>(inner: Reader<T>): Reader<T | undefined> {
  return (value, where) => nullable(inner)(value, where) ?? undefined;
}

/** A field that may be absent in a message. */
function optional<T>(inner: Reader<T>, absent: () => T): Reader<T> {
  return (value, where) => (value === undefined ? absent() : inner(value, where));
}

/** A field whose reader returns `undefined` is left out. */
function object<F extends Record<string, Reader<unknown>>>(
  name: string,
  fields: F,
  { closed = false } = {},
): Reader<{ [K in keyof F]: Read<F[K]> }> {
  return (value, where) => {
    const given = new Map(entries(value, where || name));
    const unknown = [...given.keys()].filter((key) => !Object.hasOwn(fields, key));
    if (closed && unknown.length > 0)
      throw new ContractError(`${name} has unknown fields: ${unknown.join(", ")}`);
    const found = Object.entries(fields).map(([key, read]) => {
      const field = `${name}.${key}`;
      const known = read(given.get(key), field);
      if (known === undefined && read === anything) throw new ContractError(`${field} is missing`);
      return [key, known] as const;
    });
    return Object.fromEntries(found.filter(([, v]) => v !== undefined)) as {
      [K in keyof F]: Read<F[K]>;
    };
  };
}

/** Returns `version` if its major version is known. */
export function checkVersion(version: unknown): string {
  const parts = typeof version === "string" ? /^([0-9]{1,5})\.([0-9]{1,5})$/.exec(version) : null;
  const [major, minor] = [Number(parts?.[1]), Number(parts?.[2])];
  if (!parts || Math.max(major, minor) > 0xffff)
    throw new ContractError(`malformed contract version ${JSON.stringify(version)}`);
  if (major !== Number(CONTRACT_VERSION.split(".")[0]))
    throw new ContractError(
      `unsupported contract major version ${major} (this package speaks ${CONTRACT_VERSION})`,
    );
  return `${major}.${minor}`;
}

const contract_version: Reader<string> = checkVersion;

const Verdict = oneOf("ALLOW", "CONFIRM", "BLOCK");
export type Verdict = Read<typeof Verdict>;
const TaintLabel = oneOf("KNOWN", "INFERRED", "UNKNOWN");
export type TaintLabel = Read<typeof TaintLabel>;
const RiskTier = oneOf("low", "medium", "high");
const OperationKind = oneOf(
  "mcp_tool", "http_request", "shell_exec", "file_open", "file_write", "ipc_send",
  "agent_spawn",
);
export type OperationKind = Read<typeof OperationKind>;
const ArgumentKind = oneOf("url", "host", "path", "command", "recipient", "opaque", "content");
export type ArgumentKind = Read<typeof ArgumentKind>;
const Trust = oneOf("trusted", "untrusted");
export type Trust = Read<typeof Trust>;
const SourceKind = oneOf(
  "user_instruction", "trusted_config", "tool_result", "tool_metadata", "retrieved_document",
  "email", "web_page", "file", "agent_message", "environment",
);
export type SourceKind = Read<typeof SourceKind>;
const EvidenceKind = oneOf(
  "declared", "observed", "trusted_scope", "lexical", "structural", "encoded", "semantic",
);
const kinds = set(
  EvidenceKind,
  (a, b) => EvidenceKind.allowed.indexOf(a) - EvidenceKind.allowed.indexOf(b),
);
const SpanRole = oneOf(
  "scheme", "userinfo", "registrable_domain", "subdomain", "port", "path_segment", "query_key",
  "query_value", "fragment", "executable", "env_assignment", "flag", "operand", "redirect_file",
  "substitution", "path_root", "path_traversal", "recipient", "opaque", "text", "json_key",
  "ambiguous",
);
const EventKind = oneOf(
  "decision", "input_observed", "approval_consumed", "approval_granted", "approval_denied",
  "capability_revoked", "capability_presented", "agent_spawned", "sandbox_ran", "session_stopped",
  "role_changed", "control_action", "policy_activated", "call_journaled",
  "budget_charged", "log_recovered",
);
const SealKind = oneOf("head", "checkpoint");
const closed = { closed: true };

/** The canonical form of every mediated action. */
const ActionRequest = object("ActionRequest", {
  contract_version,
  agent_id: text,
  session_id: text,
  operation: OperationKind,
  target: text,
  arguments: map(object("TypedArgument", { kind: ArgumentKind, value: anything })),
  declared_lineage: optional(map(list(text)), () => ({})),
  observed_inputs: optional(list(text), () => []),
});
export type ActionRequest = Read<typeof ActionRequest>;

/** Content that reached the agent and may influence later actions. */
const ObservedInput = object("ObservedInput", {
  contract_version,
  session_id: text,
  source: SourceKind,
  trust: Trust,
  origin: text,
  content: text,
});
export type ObservedInput = Read<typeof ObservedInput>;

/**
 * What another agent sent. The text is untrusted either way; `tainted` says that
 * untrusted content is known to have influenced it.
 */
const AgentMessage = object(
  "AgentMessage",
  {
    contract_version,
    session_id: text,
    sender: text,
    recipient: text,
    text,
    span_id: text,
    label: TaintLabel,
    tainted: flag,
    source_span_ids: ids,
  },
  closed,
);
export type AgentMessage = Read<typeof AgentMessage>;

/** Where one piece of an argument, such as the domain of a URL, came from. */
const SubSpan = object("SubSpan", {
  span: object("ArgumentSpan", { pointer: text, role: SpanRole, text, critical: flag }),
  label: TaintLabel,
  tainted: flag,
  evidence: kinds,
  source_span_ids: ids,
  trusted_span_ids: ids,
  confidence: whole(8),
});
export type SubSpan = Read<typeof SubSpan>;

const Provenance = object("Provenance", {
  contract_version,
  label: TaintLabel,
  tainted: flag,
  sub_spans: list(SubSpan),
});
export type Provenance = Read<typeof Provenance>;

const ProvenanceReport = object("ProvenanceReport", {
  arguments: map(Provenance),
  session_untrusted_seen: flag,
});
export type ProvenanceReport = Read<typeof ProvenanceReport>;

/** Everything a decision may depend on. */
const PolicyInput = object("PolicyInput", {
  contract_version,
  request: ActionRequest,
  risk: RiskTier,
  provenance: nullable(ProvenanceReport),
  approval_validated: flag,
  nonce: whole(64),
});
export type PolicyInput = Read<typeof PolicyInput>;

/** Why one piece of an argument contributed to a decision. */
const Evidence = object("Evidence", {
  argument: text,
  pointer: text,
  role: SpanRole,
  excerpt: text,
  critical: flag,
  label: TaintLabel,
  tainted: flag,
  kinds,
  source_span_ids: ids,
  trusted_span_ids: ids,
});
export type Evidence = Read<typeof Evidence>;

const PolicyDecision = object("PolicyDecision", {
  contract_version,
  decision_id: text,
  verdict: Verdict,
  reason_code: text,
  matched_rules: list(text),
  labels: map(TaintLabel),
  evidence: list(Evidence),
  action_digest: text,
  input_digest: text,
  policy_digest: text,
});
export type PolicyDecision = Read<typeof PolicyDecision>;

/** What a person approved or denied: one held decision, for one action. */
const ApprovalClaims = object(
  "ApprovalClaims",
  {
    contract_version,
    decision_id: text,
    action_digest: text,
    session_id: text,
    approver: text,
    expires_at_ms: whole(64),
  },
  closed,
);
export type ApprovalClaims = Read<typeof ApprovalClaims>;

/** Envelope of one audit record. */
const AuditEvent = object(
  "AuditEvent",
  {
    contract_version,
    sequence: whole(64),
    session_id: text,
    kind: EventKind,
    payload_hash: text,
    previous_hash: text,
    timestamp_ms: whole(64),
    decision_id: nullable(text),
  },
  closed,
);
export type AuditEvent = Read<typeof AuditEvent>;

/** An amount of everything that is counted against budgets. */
const Usage = object("Usage", {
  tokens: whole(64),
  /** Millionths of the currency of the operator's price table. */
  cost_micros: whole(64),
  network_bytes: whole(64),
});
export type Usage = Read<typeof Usage>;

/** A budget that is used up, or too small for an action. */
const BudgetShortage = object("BudgetShortage", {
  capability: text,
  budget: oneOf("tokens", "cost_micros", "network_bytes"),
  limit: whole(64),
  used: whole(64),
  wanted: whole(64),
});
export type BudgetShortage = Read<typeof BudgetShortage>;

/** Payload of a decision event. */
const DecisionRecord = object("DecisionRecord", {
  decision: PolicyDecision,
  action: ActionRequest,
  approval: nullable(ApprovalClaims),
  /** Ids of the capabilities it was made under, the operator's first. */
  capabilities: (value, where): string[] | undefined => {
    const found = optional(list(text), () => [])(value, where);
    return found.length > 0 ? found : undefined;
  },
  /** How long the gateway took, in microseconds. */
  decided_in_us: omitted(whole(64)),
  /** What was set aside for it before it was released. */
  reserved: omitted(Usage),
  /** Why it was held with the reason `budget-exhausted`. */
  shortages: (value, where): BudgetShortage[] | undefined => {
    const found = optional(list(BudgetShortage), () => [])(value, where);
    return found.length > 0 ? found : undefined;
  },
});
export type DecisionRecord = Read<typeof DecisionRecord>;

/** A signed statement about the first `size` events of a log. */
const Seal = object(
  "Seal",
  {
    contract_version,
    kind: SealKind,
    size: whole(64),
    head_hash: text,
    merkle_root: text,
    timestamp_ms: whole(64),
  },
  closed,
);
export type Seal = Read<typeof Seal>;

/** Without one of the last three, there is no limit of that kind. */
const CapabilityBudget = object(
  "CapabilityBudget",
  {
    max_calls: whole(64),
    max_children: whole(32),
    max_tokens: omitted(whole(64)),
    /** Millionths of the currency of the operator's price table. */
    max_cost_micros: omitted(whole(64)),
    max_network_bytes: omitted(whole(64)),
  },
  closed,
);
export type CapabilityBudget = Read<typeof CapabilityBudget>;

const CapabilityClaims = object(
  "CapabilityClaims",
  {
    contract_version,
    issuer: text,
    subject_agent: text,
    session_id: text,
    operations: list(OperationKind),
    resources: ids,
    budget: CapabilityBudget,
    expires_at_ms: whole(64),
    revocation_id: text,
    parents: list(text),
  },
  closed,
);
export type CapabilityClaims = Read<typeof CapabilityClaims>;

/** No network at all, or only the mediating proxy at an address. */
export type NetworkPolicy = "deny_all" | { proxy_only: { address: string } };
const NetworkPolicy: Reader<NetworkPolicy> = (value, where) => {
  if (value === "deny_all") return value;
  const given = entries(value, where);
  if (given.length !== 1 || given[0]?.[0] !== "proxy_only")
    throw new ContractError(`${where}: unknown network policy`);
  return { proxy_only: object("ProxyOnly", { address: text }, closed)(given[0][1], where) };
};

/** What a sandboxed program may reach. Every grant is explicit. */
const SandboxSpec = object(
  "SandboxSpec",
  {
    contract_version,
    agent_id: text,
    session_id: text,
    command: list(text),
    working_dir: text,
    environment: optional(list(pair(text, text)), () => []),
    read_only_paths: optional(list(text), () => []),
    writable_paths: optional(list(text), () => []),
    network: optional(NetworkPolicy, (): NetworkPolicy => "deny_all"),
    limits: object(
      "ResourceLimits",
      {
        memory_bytes: whole(64),
        max_processes: whole(32),
        // 1000 is one processor. The process sandbox needs a multiple of that.
        cpu_millis_per_second: whole(32),
        wall_clock_ms: whole(64),
      },
      closed,
    ),
  },
  closed,
);
export type SandboxSpec = Read<typeof SandboxSpec>;

const contracts = {
  ActionRequest, AgentMessage, ApprovalClaims, AuditEvent, CapabilityClaims, DecisionRecord, Evidence,
  ObservedInput, PolicyDecision, PolicyInput, Provenance, ProvenanceReport, SandboxSpec, Seal,
  SubSpan, Verdict,
};
export type ContractName = keyof typeof contracts;
export type Contract<N extends ContractName> = Read<(typeof contracts)[N]>;

/** Checks a decoded JSON value and returns it as that contract. */
export function readContract<N extends ContractName>(name: N, value: unknown): Contract<N> {
  return contracts[name](value, name) as Contract<N>;
}
