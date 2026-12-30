"use strict";
// Everything shown here can contain text an attacker wrote. It only ever
// reaches the page as text nodes, never as markup.

const POLL_MS = 1000;
const MAX_ROWS = 400;
const MAX_NODES = 14;

/* State */

let last = null;
let connected = true;
let isSignedOut = false;
let chain = null;
// What a view does when events were added.
const changed = {};
const sessions = new Map();

/* Activity */

let filter = "all";

function addRows(added, isNew) {
  const stream = $("stream");
  stream.prepend(...added.slice(-MAX_ROWS).reverse().map((event) => {
    const node = row(event, isNew);
    node.hidden = filter !== "all" && node.dataset.type !== filter;
    return node;
  }));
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
  // Nobody can approve what they cannot see.
  const answers = [["Deny", "deny", "act"], ["Approve once", "approve", "act primary"]].slice(0, event.payload.privacy ? 1 : 2);
  const buttons = !may("answer") ? [] : answers.map(([label, answer, style]) =>
    el("button", { class: style, "aria-label": `${label}: ${action.target}`, onclick: () => respond(answer) }, label));
  const time = el("span", {});
  const node = el("article", { class: isNew ? "card new" : "card" },
    el("header", {}, el("h3", {}, `${action.agent_id} wants to run ${action.target}`), time),
    el("div", { class: "content" }, argumentList(action), reasons(decision), hidden(event)),
    el("footer", {}, status, ...buttons));
  if (event.payload.privacy) status.textContent = "What cannot be seen here can only be denied.";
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
window.addEventListener("resize", drawEdges);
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


