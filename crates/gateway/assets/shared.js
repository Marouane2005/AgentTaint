"use strict";
// What the dashboard and the fleet page have in common. Everything shown there
// can contain text an attacker wrote. It only ever reaches the page as text
// nodes, never as markup.

const SHOWN_REASONS = 5;
const WORDS = { ALLOW: "Allowed", CONFIRM: "Held", BLOCK: "Blocked", read: "Read" };
// Rule names of the built-in policy. Others are shown as they are.
const REASONS = {
  "allow-high-trusted-authority": "critical parts are trusted",
  "allow-low": "low risk",
  "allow-medium": "medium risk, critical parts are trusted",
  "approval-bound-allow": "approved by a person",
  "audit-unavailable": "the log could not be written",
  "block-critical-sub-span-tainted": "untrusted content chose a critical part",
  "block-low-critical-unverified": "a critical part has no known origin",
  "block-medium-unknown-origin": "a critical part has no known origin",
  "block-medium-untrusted-influence": "contains untrusted content",
  "block-unknown-high-risk": "high risk, origin unknown",
  "block-untrusted-influence": "contains untrusted content",
  "blocked-destination": "destination is on the block list",
  "agent-depth-limit": "the agent would be too far from the operator",
  "agent-limit": "no more agents can be started in this session",
  "budget-exhausted": "its budget of tokens, money or network bytes is used up",
  "capability-exhausted": "the budget of its capability is used up",
  "capability-expired": "its capability has expired",
  "capability-invalid": "its capability is not genuine",
  "capability-missing": "no capability was presented",
  "capability-not-granted": "its capability does not cover this",
  "capability-of-another-holder": "its capability belongs to another agent or session",
  "capability-revoked": "its capability was revoked",
  "confirm-critical-sub-span-tainted": "untrusted content chose a critical part",
  "confirm-high-risk": "high risk",
  "confirm-low-critical-unverified": "a critical part has no known origin",
  "confirm-medium-unknown-origin": "origin unknown",
  "confirm-medium-untrusted-influence": "contains untrusted content",
  "confirm-unknown-high-risk": "high risk, origin unknown",
  "allow-sandboxed-command": "trusted program, runs in the sandbox",
  "confirm-untrusted-influence": "contains untrusted content",
  "decision-timeout": "the decision took too long",
  "denied-by-approver": "denied by a person",
  "denylisted-tool": "tool is on the deny list",
  "fail-closed-taint-unavailable": "origins could not be checked",
  "guard-critical-sub-span": "a critical part is not trusted",
  "internal-network-destination": "destination is an internal address",
};
const $ = (id) => document.getElementById(id);

function el(tag, attributes = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes)) {
    if (name.startsWith("on")) node.addEventListener(name.slice(2), value);
    else if (value === true) node.setAttribute(name, "");
    else if (value !== false && value != null) node.setAttribute(name, value);
  }
  node.append(...children.filter((child) => child != null));
  return node;
}

const clock = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
const number = new Intl.NumberFormat();
const mark = (kind) => el("i", { class: `mark ${kind}`, "aria-hidden": "true" });
const words = (text) => String(text).replaceAll(/[_-]/g, " ");
const because = (code) => REASONS[code] ?? words(code);
const show = (value) => (typeof value === "string" ? value : JSON.stringify(value, null, 1));

function age(ms) {
  const seconds = Math.max(0, Math.round(ms / 1000));
  if (seconds < 60) return `${seconds} s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min ago`;
  return `${Math.floor(seconds / 3600)} h ago`;
}

const seconds = (ms) => `${number.format(ms / 1000)} s`;
const short = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 });
function size(bytes) {
  const unit = [["GiB", 2 ** 30], ["MiB", 2 ** 20], ["KiB", 2 ** 10]].find(([, many]) => bytes >= many);
  return unit ? `${short.format(bytes / unit[1])} ${unit[0]}` : `${number.format(bytes)} B`;
}
const price = new Intl.NumberFormat(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 6 });
// What is counted against budgets, with its name and how it is written.
const COUNTED = {
  tokens: ["Tokens", (n) => number.format(n)],
  cost_micros: ["Cost", (n) => price.format(n / 1e6)],
  network_bytes: ["Network", size],
};
const amounts = (usage) => Object.entries(COUNTED).filter(([kind]) => usage?.[kind]).map(([kind, [label, write]]) => `${label} ${write(usage[kind])}`).join(", ");
const shortages = (all) => all?.map(({ capability, budget, limit, used, wanted }) => {
  const [label, write] = COUNTED[budget];
  return `${label}: ${write(used)} of ${write(limit)} used, needs ${write(wanted)} (capability ${capability})`;
}).join("\n");

function notice(node, kind, text) {
  node.hidden = !text;
  node.replaceChildren(...(text ? [mark(kind), el("span", {}, text)] : []));
}

/* State */

let csrf = "";
let clockSkew = 0;
let me = { name: "", role: "", may: [] };
const may = (right) => me.may.includes(right);
// What a view does when it is opened.
const opened = {};
const events = [];
const sources = new Map();

/* Views */

const tabs = [...document.querySelectorAll("[role=tab]")];

function openView(name, focus = false) {
  const chosen = tabs.find((tab) => tab.id === `tab-${name}`) ?? tabs[0];
  for (const tab of tabs) {
    const active = tab === chosen;
    tab.setAttribute("aria-selected", active);
    tab.tabIndex = active ? 0 : -1;
    $(tab.getAttribute("aria-controls")).hidden = !active;
  }
  if (focus) chosen.focus();
  scrollTo(0, 0);
  chosen.scrollIntoView({ block: "nearest", inline: "nearest" });
  moveMarker();
  opened[chosen.id.slice(4)]?.();
}

const visible = (name) => !$(`view-${name}`).hidden;

async function call(path, body) {
  const options = body && {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
    body: JSON.stringify(body),
  };
  const reply = await fetch(path, options);
  const result = await reply.json().catch(() => ({ error: `the answer was ${reply.status}` }));
  if (!reply.ok) throw new Error(result.error);
  return result;
}

function moveMarker() {
  const tab = tabs.find((t) => t.getAttribute("aria-selected") === "true");
  document.querySelector(".marker").style.transform = `translateX(${tab.offsetLeft}px) scaleX(${tab.offsetWidth})`;
}

for (const [index, tab] of tabs.entries()) {
  tab.addEventListener("click", () => { location.hash = tab.id.slice(4); });
  tab.addEventListener("keydown", (event) => {
    const step = { ArrowRight: 1, ArrowLeft: -1 }[event.key];
    if (!step) return;
    const next = tabs[(index + step + tabs.length) % tabs.length];
    history.replaceState(null, "", `#${next.id.slice(4)}`);
    openView(next.id.slice(4), true);
  });
}
window.addEventListener("hashchange", () => openView(location.hash.slice(1)));
window.addEventListener("resize", moveMarker);

/* Shared pieces */

function origin(item) {
  const from = [...item.source_span_ids].map((id) => sources.get(id)?.origin ?? id);
  if (item.tainted) return `came from untrusted content${from.length ? ` (${from.join(", ")})` : ""}`;
  if (item.trusted_span_ids.length) return "is vouched for by a trusted source";
  return "has no known origin";
}

function argumentList(action) {
  const list = el("dl", { class: "facts" });
  for (const [name, { value }] of Object.entries(action.arguments)) {
    // The log keeps free text as a digest only.
    const digest = value && typeof value === "object" && value.sha256;
    const text = !digest ? show(value) : typeof value.bytes === "number" ? `${number.format(value.bytes)} bytes of text, SHA-256 ${digest}` : `text, ${digest}`;
    list.append(el("dt", {}, name), el("dd", { class: "value", tabindex: text.length > 600 ? 0 : null }, text));
  }
  return list;
}

function reasons(decision) {
  if (!decision.evidence.length) return null;
  const items = decision.evidence.map((item) =>
    el("li", {}, mark(item.tainted ? "tainted" : item.label === "KNOWN" ? "trusted" : "read"),
      el("span", {}, `${words(item.role)} `, el("code", {}, item.excerpt), ` ${origin(item)}`)));
  // The pieces that matter most come first.
  const rest = items.splice(items.length > SHOWN_REASONS + 1 ? SHOWN_REASONS : items.length);
  const more = rest.length ? el("details", {}, el("summary", {}, `${rest.length} more`), el("ol", {}, ...rest)) : null;
  return el("div", { class: "why" }, el("h4", {}, "Why"), el("ol", {}, ...items), more);
}

// The log does not say everything here, or this page has no key for it.
function hidden({ payload: { privacy } }) {
  if (!privacy) return null;
  const why = privacy.mode === "hash" ? "The log keeps only keyed hashes of the rest." : "The rest is encrypted, and this page cannot open it.";
  return el("p", { class: "note" }, `${why} Key ${privacy.key}.`);
}

/* Events */

const decided = (id) => events.find((event) => event.kind === "decision" && event.decision_id === id);
const commandOf = (event) => decided(event.decision_id)?.payload.action.arguments.command?.value ?? "";

function ending({ exit, denied, denied_omitted: omitted }) {
  const refused = denied.length + omitted;
  const end = exit === 125 ? "not run" : exit === 124 ? "out of time" : exit === null || exit === 137 ? "killed" : `exit ${exit}`;
  return refused ? `${end}, ${number.format(refused)} refused` : end;
}

function runDetails(event) {
  const { spec, denied, denied_omitted: omitted, duration_ms: time } = event.payload;
  const refusals = denied.map((d) => el("li", {}, mark("BLOCK"), el("span", {}, `${d.program ?? "a program"} `, el("code", {}, d.call ?? "?"), ` ${d.path ?? d.address ?? ""} ${d.error ?? ""}`)));
  if (omitted) refusals.push(el("li", {}, mark("BLOCK"), el("span", {}, `${number.format(omitted)} more`)));
  return [
    el("pre", { class: "value" }, commandOf(event) || "The command is no longer shown here."),
    refusals.length ? el("div", { class: "why" }, el("h4", {}, "Refused"), el("ol", {}, ...refusals)) : null,
    facts({ Agent: spec.agent_id, Session: event.session, Time: seconds(time), Writable: spec.writable_paths.join("\n"), "Read only": spec.read_only_paths.join("\n"), Network: networkOf(spec.network), Decision: event.decision_id, Event: event.sequence }),
  ];
}

const networkOf = (network) => (network === "deny_all" ? "none" : `only the proxy at ${network.proxy_only.address}`);

function describe(event) {
  const { kind, payload } = event;
  if (kind === "decision") {
    const { decision, action } = payload;
    const main = decision.evidence.find((e) => e.critical) ?? decision.evidence[0];
    const first = Object.values(action.arguments).find((a) => !a.value?.sha256);
    return {
      type: decision.verdict, word: WORDS[decision.verdict], name: action.target,
      gist: main?.excerpt ?? (first ? show(first.value) : ""), reason: because(decision.reason_code),
      inside: [argumentList(action), reasons(decision),
        facts({ Session: event.session, Agent: action.agent_id, Rules: decision.matched_rules.join(", "), "Budget used up": shortages(payload.shortages), Reserved: amounts(payload.reserved), Decision: decision.decision_id, Event: event.sequence })],
    };
  }
  if (kind === "budget_charged") {
    const used = amounts(payload.used) || "nothing";
    return {
      type: "read", word: payload.settled ? "Used" : "Using", name: "budget", gist: used, reason: "",
      inside: [facts({ Counted: used, Against: payload.capabilities.join("\n"), Session: event.session, Decision: event.decision_id, Event: event.sequence })],
    };
  }
  if (kind === "input_observed") {
    return {
      type: payload.trust === "trusted" ? "trusted" : "tainted", word: WORDS.read, name: words(payload.source), gist: payload.origin, reason: payload.trust,
      inside: [facts({ Origin: payload.origin, Session: event.session, Size: `${number.format(payload.bytes)} bytes`, "SHA-256": payload.sha256, Id: payload.span_id, Event: event.sequence })],
    };
  }
  if (kind === "sandbox_ran") {
    return {
      type: "read", word: "Ran", name: payload.sandbox, gist: commandOf(event), reason: ending(payload),
      inside: [...runDetails(event)],
    };
  }
  if (kind === "role_changed") {
    return {
      type: "read", word: "Role", name: payload.name, gist: payload.role ?? "removed", reason: `by ${payload.person}`,
      inside: [facts({ Name: payload.name, Role: payload.role ?? "none", By: payload.person, Event: event.sequence })],
    };
  }
  if (kind === "policy_activated") {
    return {
      type: "read", word: "Policy", name: payload.name, gist: `version ${payload.version}`, reason: "signed bundle",
      inside: [facts({ Name: payload.name, Version: payload.version, "SHA-256": payload.sha256, Publisher: payload.publisher, "Policy digest": payload.policy_digest, Contract: payload.contract_version, Event: event.sequence })],
    };
  }
  if (kind === "call_journaled") {
    const step = words((payload.event ?? "").toLowerCase());
    const isDoubtful = /IN_DOUBT|TRANSPORT_LOST/.test(`${payload.event} ${payload.outcome}`);
    const { epoch, event: _, privacy, target, ...rest } = payload;
    // Without the keys of the log, there is a hash in place of the amount.
    const amount = typeof target?.minor === "number" ? `${target.minor} minor units of ${target.currency_code}` : target?.minor;
    return {
      type: isDoubtful ? "CONFIRM" : "read", word: isDoubtful ? "In doubt" : "Journal", name: payload.tool ?? payload.call_id ?? payload.compensation_id ?? "gateway",
      gist: step, reason: words((payload.decision ?? payload.outcome ?? "").toLowerCase()),
      inside: [facts({ ...rest, target: amount, Session: event.session, Lease: epoch, Event: event.sequence })],
    };
  }
  if (kind === "control_action") {
    const { right, reason, asked } = payload.detail;
    const isRefused = payload.action === "refused" || Boolean(reason);
    return {
      type: isRefused ? "BLOCK" : "read", word: isRefused ? "Refused" : "Used", name: words(right ?? asked ?? (reason ? "sign_in" : payload.action)), gist: reason ? words(reason) : "",
      reason: [payload.person ?? "unknown", payload.role].filter(Boolean).join(", "),
      inside: [facts({ ...payload.detail, Event: event.sequence })],
    };
  }
  if (kind === "capability_presented") {
    return {
      type: "read", word: "Granted", name: payload.subject_agent, gist: payload.resources.join(", "), reason: payload.operations.map(words).join(", "),
      inside: [facts({ Session: event.session, Operations: payload.operations.join(", "), Resources: payload.resources.join("\n"), Capability: payload.revocation_id, Event: event.sequence })],
    };
  }
  const word = { approval_granted: "Approved", approval_denied: "Denied", approval_consumed: "Used", capability_revoked: "Revoked", agent_spawned: "Started", session_stopped: "Stopped", log_recovered: "Recovered" }[kind];
  const type = { approval_granted: "ALLOW", approval_denied: "BLOCK", capability_revoked: "BLOCK", session_stopped: "BLOCK" }[kind] ?? "read";
  return {
    type, word, name: { log_recovered: "log", capability_revoked: "capability", agent_spawned: "agent", session_stopped: "session" }[kind] ?? "approval", gist: event.decision_id ?? payload.agent ?? payload.capability ?? event.session_id,
    reason: payload.approver ? `by ${payload.approver}` : "",
    inside: [facts({ Session: event.session, Decision: event.decision_id, Log: event.log, Event: event.sequence })],
  };
}

function facts(entries) {
  const list = el("dl", { class: "facts why" });
  for (const [name, value] of Object.entries(entries)) {
    if (value != null && value !== "") list.append(el("dt", {}, name), el("dd", { class: "value" }, String(value)));
  }
  return list;
}

function row(event, isNew) {
  const about = describe(event);
  const node = el("details", { class: isNew ? "row new" : "row", "data-type": event.kind === "decision" ? about.type : "read" },
    el("summary", {},
      el("time", { datetime: new Date(event.time).toISOString() }, clock.format(event.time)),
      el("span", { class: "verdict" }, mark(about.type), about.word),
      el("span", { class: "name" }, about.name),
      el("span", { class: "gist" }, about.gist),
      el("span", { class: "reason" }, about.reason)));
  // Built when opened: most rows never are.
  node.addEventListener("toggle", () => {
    if (node.open && node.children.length === 1) node.append(el("div", { class: "inside" }, ...[...about.inside, hidden(event)].filter(Boolean)));
  });
  return node;
}

function known({ input, call: asked }) {
  const raw = el("details", { class: "raw" }, el("summary", {}, "The request as it was recorded"), el("pre", { tabindex: 0 }, JSON.stringify(asked, null, 2)));
  if (!input) return [el("p", { class: "note" }, "This request led to no decision."), raw];
  const parts = Object.entries(input.provenance?.arguments ?? {}).map(([name, found]) =>
    el("div", { class: "why" }, el("h4", {}, name, el("span", { class: "extra" }, found.label)),
      el("ol", {}, ...found.sub_spans.map((part) => el("li", {}, mark(part.tainted ? "tainted" : part.label === "KNOWN" ? "trusted" : "read"),
        el("span", {}, `${words(part.span.role)} `, el("code", {}, part.span.text), ` ${origin(part)}`, part.span.critical ? ", decides where it lands" : ""))))));
  const about = facts({ Risk: input.risk, Approved: input.approval_validated ? "yes, once" : "no", "Read before": `${number.format(input.request.observed_inputs.length)} inputs` });
  about.classList.remove("why");
  return [about, ...(parts.length ? parts : [el("p", { class: "note" }, input.provenance ? "It had no arguments." : "Origins could not be checked.")]), raw];
}

/* People */

// Each page has a `showPeople` of its own.
async function changeRole(name, role, more = {}, hasAccount = false) {
  $("invitation").hidden = true;
  try {
    const { token } = await call("/api/people", { name, role, ...more });
    notice($("people-status"), role ? "ALLOW" : "read", role ? `${name} is ${role} now. Earlier links no longer work.` : hasAccount ? `${name} is signed out. To keep them out, change their groups at the identity provider.` : `${name} has no role any more, and is signed out.`);
    if (token) {
      $("link").value = `${location.origin}/?token=${token}`;
      document.querySelector("#invitation label").textContent = `Link for ${name}`;
      $("copy").textContent = "Copy";
      $("invitation").hidden = false;
    }
    $("add").reset();
  } catch (error) {
    notice($("people-status"), "BLOCK", `Nothing was changed: ${error.message}.`);
  }
  document.activeElement?.blur();
  await showPeople();
}

$("sign-out").addEventListener("click", async () => {
  try {
    await call("/api/sign-out", {});
    location.assign("/");
  } catch (error) {
    notice($("people-status"), "BLOCK", `Signing out was not recorded: ${error.message}.`);
  }
});
$("copy").addEventListener("click", async () => {
  $("link").select();
  try {
    await navigator.clipboard.writeText($("link").value);
    $("copy").textContent = "Copied";
  } catch {
    $("copy").textContent = "Press Ctrl+C";
  }
});
