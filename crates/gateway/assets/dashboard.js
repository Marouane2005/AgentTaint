"use strict";
// Everything shown here can contain text an attacker wrote. It only ever
// reaches the page as text nodes, never as markup.

const POLL_MS = 1000;
const MAX_ROWS = 400;
const MAX_NODES = 14;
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

/* State */

let csrf = "";
let last = null;
let connected = true;
let isSignedOut = false;
let chain = null;
let clockSkew = 0;
let me = { name: "", role: "", may: [] };
const may = (right) => me.may.includes(right);
// What a view does when it is opened, and when events were added.
const opened = {};
const changed = {};
const events = [];
const sources = new Map();
const sessions = new Map();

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
window.addEventListener("resize", () => { moveMarker(); drawEdges(); });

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
    const text = digest ? `${number.format(value.bytes)} bytes of text, SHA-256 ${value.sha256}` : show(value);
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

/* Activity */

let filter = "all";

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
        facts({ Session: event.session, Agent: action.agent_id, Rules: decision.matched_rules.join(", "), Decision: decision.decision_id, Event: event.sequence })],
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
  if (kind === "control_action") {
    const { right, reason } = payload.detail;
    const isRefused = Boolean(right || reason);
    return {
      type: isRefused ? "BLOCK" : "read", word: isRefused ? "Refused" : "Used", name: words(right ?? (reason ? "sign_in" : payload.action)), gist: reason ? words(reason) : "",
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
    if (node.open && node.children.length === 1) node.append(el("div", { class: "inside" }, ...about.inside.filter(Boolean)));
  });
  node.hidden = filter !== "all" && node.dataset.type !== filter;
  return node;
}

function addRows(added, isNew) {
  const stream = $("stream");
  stream.prepend(...added.slice(-MAX_ROWS).reverse().map((event) => row(event, isNew)));
  while (stream.children.length > MAX_ROWS) stream.lastChild.remove();
  streamEmpty();
}

function streamEmpty() {
  const some = [...$("stream").children].some((r) => !r.hidden);
  $("stream").hidden = !some;
  $("stream-empty").hidden = some;
  $("stream-empty").textContent = events.length ? "No events of this kind." : "No events yet. They appear here as the agent works.";
}

for (const button of document.querySelectorAll("[data-show]")) {
  button.addEventListener("click", () => {
    filter = button.dataset.show;
    for (const other of document.querySelectorAll("[data-show]")) other.setAttribute("aria-pressed", other === button);
    for (const r of $("stream").children) r.hidden = filter !== "all" && r.dataset.type !== filter;
    streamEmpty();
  });
}

/* Approvals. Answered cards keep their place until the view is left, so that
   no button moves under the pointer. */

const cards = new Map();

function card(event, isNew) {
  const { action, decision } = event.payload;
  const status = el("p", { role: "status" });
  const buttons = !may("answer") ? [] : [["Deny", "deny", "act"], ["Approve once", "approve", "act primary"]].map(([label, answer, style]) =>
    el("button", { class: style, "aria-label": `${label}: ${action.target}`, onclick: () => respond(answer) }, label));
  const time = el("span", {});
  const node = el("article", { class: isNew ? "card new" : "card" },
    el("header", {}, el("h3", {}, `${action.agent_id} wants to run ${action.target}`), time),
    el("div", { class: "content" }, argumentList(action), reasons(decision)),
    el("footer", {}, status, ...buttons));
  if (!buttons.length) status.textContent = `Waiting for somebody who may answer. As ${me.role}, you may not.`;
  const entry = { node, time, at: event.time, answered: false, settle };

  function settle(kind, text) {
    entry.answered = true;
    node.classList.add("answered");
    buttons.forEach((button) => button.remove());
    status.className = "";
    status.replaceChildren(mark(kind), text);
  }

  async function respond(answer) {
    buttons.forEach((button) => { button.disabled = true; });
    status.replaceChildren();
    try {
      const result = await call("/api/answer", { decision_id: decision.decision_id, action_digest: decision.action_digest, answer });
      if (answer === "approve") settle("ALLOW", `Approved. The agent can repeat this action once within ${result.minutes} min.`);
      else settle("BLOCK", "Denied. This action stays blocked for the rest of the session.");
      countWaiting();
      poll();
    } catch (error) {
      status.className = "problem";
      status.textContent = `Not answered: ${error.message}.`;
      buttons.forEach((button) => { button.disabled = false; });
    }
  }
  return entry;
}

function showPending(pending, isNew) {
  const open = new Set(pending.map((event) => event.decision_id));
  for (const event of pending) {
    if (cards.has(event.decision_id)) continue;
    const entry = card(event, isNew);
    cards.set(event.decision_id, entry);
    $("inbox").append(entry.node);
  }
  for (const [id, entry] of cards) {
    if (!open.has(id) && !entry.answered) entry.settle("read", "No longer waiting. It was answered elsewhere or asked again.");
    entry.time.textContent = age(Date.now() + clockSkew - entry.at);
  }
  countWaiting();
}

// Shows only what the server would do for this person.
function becameSomebody(somebody) {
  me = somebody;
  for (const node of document.querySelectorAll("[data-right]")) node.classList.toggle("barred", !may(node.dataset.right));
  for (const { node } of cards.values()) node.remove();
  cards.clear();
  for (const [name, update] of Object.entries(opened)) if (visible(name)) update();
}

function clearAnswered() {
  for (const [id, entry] of cards) {
    if (entry.answered) { entry.node.remove(); cards.delete(id); }
  }
  countWaiting();
}

function countWaiting() {
  const waiting = [...cards.values()].filter((entry) => !entry.answered).length;
  $("waiting").textContent = waiting;
  $("waiting").hidden = waiting === 0;
  $("inbox-empty").hidden = cards.size > 0;
  document.title = waiting ? `(${waiting}) AgentTaint` : "AgentTaint";
  moveMarker();
}

/* Sessions */

const picks = [...document.querySelectorAll("select.session")];
const current = () => picks[0].value;
let picked = false;
let edges = [];
let selected = null;

function remember(event) {
  const session = sessions.get(event.session) ?? { sources: [], decisions: [] };
  if (event.kind === "input_observed") {
    sources.set(event.payload.span_id, event.payload);
    session.sources.push(event.payload);
  } else if (event.kind === "decision") session.decisions.push(event);
  else return;
  sessions.set(event.session, session);
}

function listSessions() {
  const known = new Set([...picks[0].options].map((option) => option.value));
  for (const id of sessions.keys()) {
    if (known.has(id)) continue;
    // The newest session is on top, and chosen until someone picks another.
    for (const pick of picks) {
      pick.prepend(el("option", { value: id }, id || "(none)"));
      if (!picked) pick.selectedIndex = 0;
    }
  }
}

function pickSession(id) {
  picked = true;
  selected = null;
  for (const pick of picks) pick.value = id;
  opened[tabs.find((t) => t.getAttribute("aria-selected") === "true").id.slice(4)]?.();
}
for (const pick of picks) pick.addEventListener("change", () => pickSession(pick.value));
opened.sessions = drawGraph;
opened.activity = clearAnswered;

function graphNode(id, kind, title, text, detail) {
  const button = el("button", { class: "node", "data-id": id, "aria-pressed": "false", title: text },
    mark(kind), el("span", {}, el("b", {}, title), el("small", {}, text)));
  button.addEventListener("click", () => select(selected === id ? null : id));
  button.addEventListener("pointerenter", () => { if (!selected) highlight(id); });
  button.addEventListener("pointerleave", () => { if (!selected) highlight(null); });
  button.detail = detail;
  return el("li", {}, button);
}

function drawGraph() {
  const session = sessions.get(current());
  const decisions = (session?.decisions ?? []).slice(-MAX_NODES).reverse();
  const has = decisions.length > 0;
  for (const id of ["graph", "legend"]) $(id).hidden = !has;
  $("graph-empty").hidden = has;
  if (!has) { $("detail").hidden = true; return; }

  edges = [];
  const used = new Set();
  const middle = [];
  const right = [];
  for (const event of decisions) {
    const { decision, action } = event.payload;
    const id = `d${event.n}`;
    right.push(graphNode(id, decision.verdict, action.target, `${WORDS[decision.verdict]}, ${because(decision.reason_code)}`,
      () => [argumentList(action), reasons(decision), facts({ Decision: decision.decision_id })]));
    for (const [name, { value }] of Object.entries(action.arguments)) {
      const parts = decision.evidence.filter((item) => item.argument === name);
      const key = `a${event.n}/${name}`;
      const tainted = parts.some((item) => item.tainted);
      const text = parts.find((item) => item.critical)?.excerpt ?? (value?.sha256 ? `${number.format(value.bytes)} bytes` : show(value));
      middle.push(graphNode(key, tainted ? "tainted" : decision.labels[name] === "KNOWN" ? "trusted" : "read", name, text, () => [argumentList({ arguments: { [name]: { value } } }), reasons({ evidence: parts })]));
      edges.push({ from: key, to: id, tainted });
      const linked = new Map();
      for (const item of parts) {
        for (const source of item.trusted_span_ids) if (!linked.has(source)) linked.set(source, false);
        for (const source of item.source_span_ids) linked.set(source, true);
      }
      for (const [source, carries] of linked) { used.add(source); edges.push({ from: `s${source}`, to: key, tainted: carries }); }
    }
  }
  // Sources that matter first, then the latest others.
  const all = session.sources;
  const shown = [...all.filter((s) => used.has(s.span_id)), ...all.filter((s) => !used.has(s.span_id)).reverse()].slice(0, Math.max(MAX_NODES, used.size));
  const left = shown.map((s) => graphNode(`s${s.span_id}`, s.trust === "trusted" ? "trusted" : "tainted", s.origin, `${s.trust}, ${words(s.source)}`,
    () => [facts({ Origin: s.origin, Trust: s.trust, Size: `${number.format(s.bytes)} bytes`, "SHA-256": s.sha256, Id: s.span_id })]));
  $("sources").replaceChildren(...left);
  $("arguments").replaceChildren(...middle);
  $("decisions").replaceChildren(...right);
  drawEdges();
  select(selected);
}

function drawEdges() {
  const graph = $("graph");
  if (graph.hidden || $("view-sessions").hidden) return;
  const base = graph.getBoundingClientRect();
  const nodes = new Map([...graph.querySelectorAll(".node")].map((node) => [node.dataset.id, node]));
  const paths = [];
  for (const edge of edges) {
    const [from, to] = [nodes.get(edge.from), nodes.get(edge.to)];
    if (!from || !to) continue;
    const a = from.getBoundingClientRect();
    const b = to.getBoundingClientRect();
    const [x1, y1, x2, y2] = [a.right - base.left - 1, a.top + a.height / 2 - base.top - 1, b.left - base.left - 1, b.top + b.height / 2 - base.top - 1];
    const bend = (x2 - x1) / 2;
    const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
    path.setAttribute("d", `M${x1} ${y1}C${x1 + bend} ${y1} ${x2 - bend} ${y2} ${x2} ${y2}`);
    if (edge.tainted) path.classList.add("tainted");
    edge.path = path;
    paths.push(path);
  }
  $("edges").replaceChildren(...paths);
  highlight(selected);
}

// Everything the node came from and led to.
function related(id) {
  const found = new Set([id]);
  for (const [near, far] of [["to", "from"], ["from", "to"]]) {
    const queue = [id];
    while (queue.length) {
      const at = queue.pop();
      for (const edge of edges) if (edge[near] === at && !found.has(edge[far])) { found.add(edge[far]); queue.push(edge[far]); }
    }
  }
  return found;
}

function highlight(id) {
  const on = id ? related(id) : null;
  for (const node of $("graph").querySelectorAll(".node")) node.classList.toggle("off", Boolean(on) && !on.has(node.dataset.id));
  for (const { from, to, path } of edges) {
    const lit = Boolean(on) && on.has(from) && on.has(to);
    path?.classList.toggle("on", lit);
    path?.classList.toggle("off", Boolean(on) && !lit);
  }
}

function select(id) {
  const nodes = [...$("graph").querySelectorAll(".node")];
  const node = nodes.find((n) => n.dataset.id === id);
  selected = node ? id : null;
  for (const other of nodes) other.setAttribute("aria-pressed", other === node);
  highlight(selected);
  $("detail").hidden = !node;
  if (node) $("detail").replaceChildren(...node.detail().filter(Boolean));
}

/* Updates */

function showChain() {
  const badge = $("chain");
  const bad = !connected || chain?.broken;
  let text = "Log intact";
  let extra = "";
  if (isSignedOut) text = "Signed out";
  else if (!connected) text = "Disconnected";
  else if (chain?.broken) text = "Log not intact";
  else if (!chain?.checked_at) text = "No log yet";
  else extra = `${number.format(chain.events)} events, checked ${age(Date.now() + clockSkew - chain.checked_at)}`;
  badge.classList.toggle("broken", Boolean(bad));
  badge.title = chain?.broken ?? "";
  badge.replaceChildren(mark(bad ? "BLOCK" : chain?.checked_at ? "ALLOW" : "read"), el("span", {}, text), extra ? el("span", { class: "extra" }, extra) : isSignedOut ? el("a", { href: "/" }, "Sign in") : "");
}

let polling = null;

// One request at a time; a second caller waits for the one under way.
function poll() {
  polling ??= update().finally(() => { polling = null; });
  return polling;
}

async function update() {
  const first = last === null;
  const added = [];
  try {
    for (let more = true; more;) {
      const reply = await fetch(`/api/state${last === null ? "" : `?after=${last}`}`);
      if (reply.status === 401) isSignedOut = true;
      if (!reply.ok) throw new Error(await reply.text());
      const state = await reply.json();
      ({ csrf, chain, more } = state);
      if (JSON.stringify(state.me) !== JSON.stringify(me)) becameSomebody(state.me);
      clockSkew = state.now - Date.now();
      added.push(...state.events);
      if (state.events.length) last = state.events.at(-1).n;
      else more = false;
      if (!more) {
        added.forEach(remember);
        events.push(...added);
        events.splice(0, events.length - 5000);
        showPending(state.pending, !first);
      }
    }
    connected = true;
  } catch {
    connected = false;
  }
  if (added.length) {
    addRows(added, !first);
    listSessions();
    if (visible("sessions") && added.some((event) => event.session === current())) drawGraph();
    for (const [name, update] of Object.entries(changed)) if (visible(name)) update();
  }
  showChain();
}


