"use strict";
// The views for agents, replays, the policy and the sandbox. As in
// dashboard.js, nothing from a log is ever markup.

const svg = (tag, attributes) => {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  return node;
};
const seconds = (ms) => `${number.format(ms / 1000)} s`;
const size = (bytes) => (bytes >= 2 ** 30 ? `${number.format(bytes / 2 ** 30)} GiB` : `${number.format(Math.round(bytes / 2 ** 20))} MiB`);

function notice(node, kind, text) {
  node.hidden = !text;
  node.replaceChildren(...(text ? [mark(kind), el("span", {}, text)] : []));
}

/* Agents */

let stopping = null;

function meter(label, used, most) {
  const bar = el("i", {});
  bar.style.transform = `scaleX(${most ? Math.min(1, used / most) : 1})`;
  return el("div", { class: used >= most ? "budget spent" : "budget" },
    el("span", {}, label), el("b", {}, `${number.format(used)} / ${number.format(most)}`),
    el("span", { class: "bar-line", role: "meter", "aria-label": label, "aria-valuemin": 0, "aria-valuemax": most, "aria-valuenow": Math.min(used, most) }, bar));
}

function stateOf(grant, isStopped) {
  const now = Date.now() + clockSkew;
  if (isStopped) return ["BLOCK", "Session stopped"];
  if (grant.revoked) return ["BLOCK", "Revoked"];
  if (grant.claims.expires_at_ms <= now) return ["read", "Expired"];
  if (grant.calls >= grant.claims.budget.max_calls) return ["BLOCK", "Used up"];
  const minutes = Math.ceil((grant.claims.expires_at_ms - now) / 60000);
  return ["ALLOW", `Valid for ${number.format(minutes)} min`];
}

// Each capability is followed by those delegated from it.
function inOrder(grants) {
  const known = new Map(grants.map((grant) => [grant.claims.revocation_id, grant]));
  const below = Map.groupBy(grants, ({ claims }) => (known.has(claims.parents.at(-1)) ? claims.parents.at(-1) : null));
  const walk = (parent, depth) => (below.get(parent) ?? []).toSorted((a, b) => (a.claims.subject_agent < b.claims.subject_agent ? -1 : 1))
    .flatMap((grant) => [{ grant, depth }, ...walk(grant.claims.revocation_id, depth + 1)]);
  return walk(null, 0);
}

async function showAgents() {
  const session = current();
  let known;
  try {
    known = await call("/api/agents");
  } catch {
    return; // The next poll says that the connection is lost.
  }
  const isStopped = known.stopped.includes(session);
  const deeds = new Map(known.agents.filter((a) => a.session === session).map((a) => [a.agent, a]));
  const grants = inOrder(known.capabilities.filter((g) => g.claims.session_id === session));
  const done = (name) => {
    const of = deeds.get(name) ?? { allowed: 0, held: 0, blocked: 0 };
    return el("p", { class: "deeds" }, ...[["ALLOW", of.allowed, "allowed"], ["CONFIRM", of.held, "held"], ["BLOCK", of.blocked, "blocked"]]
      .map(([kind, count, word]) => el("span", {}, mark(kind), el("b", {}, number.format(count)), ` ${word}`)));
  };
  const rows = grants.map(({ grant, depth }) => {
    const { claims } = grant;
    const [kind, text] = stateOf(grant, isStopped);
    const row = el("article", { class: "agent" },
      el("header", {}, el("h3", {}, claims.subject_agent), el("p", { class: "verdict" }, mark(kind), text)),
      el("dl", { class: "facts" }, el("dt", {}, "May"), el("dd", {}, claims.operations.map(words).join(", ")),
        el("dt", {}, "On"), el("dd", { class: "value" }, claims.resources.join("\n"))),
      el("div", { class: "budgets" }, meter("Actions", grant.calls, claims.budget.max_calls),
        claims.budget.max_children || grant.children ? meter("Helpers", grant.children, claims.budget.max_children) : null, done(claims.subject_agent)));
    row.style.setProperty("--depth", Math.min(depth, 4));
    return row;
  });
  const shown = new Set(grants.map(({ grant }) => grant.claims.subject_agent));
  for (const name of deeds.keys()) {
    if (shown.has(name)) continue;
    rows.push(el("article", { class: "agent" },
      el("header", {}, el("h3", {}, name || "(unnamed)"), el("p", { class: "verdict" }, mark("read"), "No capability")),
      el("p", { class: "note" }, known.capabilities.length ? "It showed none that is valid here." : "Capabilities are not configured, so the policy alone limits it."),
      el("div", { class: "budgets" }, done(name))));
  }
  $("team").replaceChildren(...rows);
  $("team").hidden = !rows.length;
  $("team-empty").hidden = rows.length > 0;
  $("stop").hidden = !rows.length || isStopped;
  if (stopping !== session) resetStop();
  if (isStopped) notice($("stop-status"), "BLOCK", "This session was stopped. The gateway refuses everything its agents still ask for.");
  else if (stopping !== session) notice($("stop-status"));
}

function resetStop() {
  stopping = null;
  $("stop").textContent = "Stop session";
  $("stop").classList.remove("primary");
}

$("stop").addEventListener("click", async () => {
  const session = current();
  if (stopping !== session) {
    stopping = session;
    $("stop").textContent = "Stop for good";
    $("stop").classList.add("primary");
    notice($("stop-status"), "CONFIRM", `Everything the agents of ${session} still ask for will be refused. This cannot be undone.`);
    return;
  }
  try {
    await call("/api/stop", { session });
    resetStop();
    await poll();
    await showAgents();
  } catch (error) {
    notice($("stop-status"), "BLOCK", `Not stopped: ${error.message}.`);
  }
});
$("stop").addEventListener("blur", () => { if (stopping) { resetStop(); notice($("stop-status")); } });
opened.agents = showAgents;
changed.agents = showAgents;

/* Replay */

let place = null; // Sequence number of the event that is shown; null follows the newest.
let timeline = [];
let asking = null;

const inSession = (id) => events.filter((event) => event.log === "gateway" && event.session === id);

function showReplay() {
  timeline = inSession(current());
  const index = Math.max(0, place === null ? timeline.length - 1 : timeline.findIndex((event) => event.sequence === place));
  const some = timeline.length > 0;
  for (const id of ["player", "moment"]) $(id).hidden = !some;
  $("replay-empty").hidden = some;
  listOthers();
  if (!some) return;
  const heights = { ALLOW: 14, CONFIRM: 25, BLOCK: 36 };
  $("ticks").setAttribute("viewBox", "0 0 1 36");
  const width = Math.min(5, Math.max(1, 500 / timeline.length));
  $("ticks").replaceChildren(...timeline.map((event, at) => {
    const kind = event.kind === "decision" ? event.payload.decision.verdict : "read";
    return svg("path", { d: `M${at / Math.max(1, timeline.length - 1)} 36v-${heights[kind] ?? 6}`, "stroke-width": width, class: kind });
  }));
  $("position").max = timeline.length - 1;
  goTo(index);
}

function goTo(index) {
  const event = timeline[Math.min(Math.max(index, 0), timeline.length - 1)];
  const at = timeline.indexOf(event);
  const isNew = $("happened").dataset.shown !== `${event.session} ${event.sequence}`;
  $("position").value = at;
  $("place").replaceChildren(el("b", {}, number.format(at + 1)), ` of ${number.format(timeline.length)}`, el("span", { class: "extra" }, `event ${event.sequence}, ${clock.format(event.time)}`));
  for (const [i, tick] of [...$("ticks").children].entries()) tick.classList.toggle("here", i === at);
  for (const button of document.querySelectorAll("[data-step]")) {
    button.disabled = ["first", "-1"].includes(button.dataset.step) ? at === 0 : at === timeline.length - 1;
  }
  if (!isNew) return;
  $("happened").dataset.shown = `${event.session} ${event.sequence}`;
  const about = describe(event);
  $("happened").replaceChildren(el("p", { class: "verdict" }, mark(about.type), `${about.word}, ${about.name}`, about.reason ? el("span", { class: "extra" }, about.reason) : ""), ...about.inside.filter(Boolean));
  // Moving on before the answer came means that nobody waits for it.
  clearTimeout(asking);
  if (may("replay")) asking = setTimeout(() => recall(event), 150);
  else $("known").replaceChildren(el("p", { class: "note" }, `The recording has everything the agents read. As ${me.role}, you may not see it.`));
}

// The server replays one thing at a time, so the page asks in turn.
let replaying = Promise.resolve();
function inTurn(ask) {
  const answer = replaying.then(ask);
  replaying = answer.catch(() => {});
  return answer;
}

async function recall(event) {
  const isCurrent = () => $("happened").dataset.shown === `${event.session} ${event.sequence}`;
  try {
    // By its turn, somebody may have moved on.
    const moment = await inTurn(() => isCurrent() && call("/api/moment", { sequence: event.sequence }));
    if (isCurrent()) $("known").replaceChildren(...known(moment));
  } catch (error) {
    if (isCurrent()) $("known").replaceChildren(el("p", { class: "note" }, `Not available: ${error.message}.`));
  }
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

function openMoment(sequence) {
  const event = events.find((e) => e.log === "gateway" && e.sequence === sequence);
  if (!event) return;
  place = sequence;
  picked = true;
  for (const pick of picks) pick.value = event.session;
  location.hash = "replay";
}

function step(index) {
  goTo(index);
  // At the end, new events are followed again.
  const at = Number($("position").value);
  place = at === timeline.length - 1 ? null : timeline[at].sequence;
}
$("position").addEventListener("input", () => step(Number($("position").value)));
for (const button of document.querySelectorAll("[data-step]")) {
  button.addEventListener("click", () => {
    const { step: by } = button.dataset;
    step(by === "first" ? 0 : by === "last" ? timeline.length - 1 : Number($("position").value) + Number(by));
  });
}

$("check-all").addEventListener("click", async () => {
  const button = $("check-all");
  button.disabled = true;
  notice($("check-status"), "CONFIRM", "Making every decision again.");
  try {
    const report = await inTurn(() => call("/api/replay", {}));
    notice($("check-status"), "ALLOW", `${number.format(report.decisions)} decisions and ${number.format(report.events)} events came out the same, byte by byte${report.skipped ? `; ${number.format(report.skipped)} are older than the recording` : ""}.`);
  } catch (error) {
    notice($("check-status"), "BLOCK", `Not reproduced: ${error.message}`);
  }
  button.disabled = false;
});

function listOthers() {
  const select = $("other");
  const chosen = select.value;
  const others = [...sessions.keys()].filter((id) => id !== current()).reverse();
  select.replaceChildren(el("option", { value: "" }, others.length ? "Choose one" : "There is no other"), ...others.map((id) => el("option", { value: id }, id || "(none)")));
  select.disabled = !others.length;
  if (others.includes(chosen)) select.value = chosen;
  compare();
}

// The longest common sequence of actions, so that one more or less in one
// session does not shift all that follow.
function align(left, right) {
  const key = ({ payload: { action } }) => `${action.operation} ${action.target} ${Object.keys(action.arguments).join()}`;
  const length = Array.from({ length: left.length + 1 }, () => new Uint16Array(right.length + 1));
  for (let i = left.length - 1; i >= 0; i--) {
    for (let j = right.length - 1; j >= 0; j--) {
      length[i][j] = key(left[i]) === key(right[j]) ? length[i + 1][j + 1] + 1 : Math.max(length[i + 1][j], length[i][j + 1]);
    }
  }
  const pairs = [];
  let [i, j] = [0, 0];
  while (i < left.length || j < right.length) {
    if (i < left.length && j < right.length && key(left[i]) === key(right[j])) pairs.push([left[i++], right[j++]]);
    else if (j >= right.length || (i < left.length && length[i + 1][j] >= length[i][j + 1])) pairs.push([left[i++], null]);
    else pairs.push([null, right[j++]]);
  }
  return pairs;
}

function compare() {
  const other = $("other").value;
  const area = $("difference");
  if (!$("other").selectedIndex) {
    area.replaceChildren(el("p", { class: "note" }, "Choose a session to see where the two went apart."));
    return;
  }
  const decisions = (id) => inSession(id).filter((event) => event.kind === "decision").slice(-MAX_ROWS);
  const pairs = align(decisions(current()), decisions(other));
  const verdict = (event) => event?.payload.decision.verdict;
  const different = pairs.filter(([a, b]) => verdict(a) !== verdict(b));
  const side = (event) => (event
    ? el("button", { class: "side", onclick: () => openMoment(event.sequence) }, mark(verdict(event)), el("span", {}, el("b", {}, WORDS[verdict(event)]), el("small", {}, because(event.payload.decision.reason_code))))
    : el("span", { class: "side none" }, "Not asked"));
  area.replaceChildren(
    el("p", { class: "note" }, `${number.format(different.length)} of ${number.format(pairs.length)} actions ended differently.`),
    different.length ? el("ol", { class: "list pairs" }, ...different.map(([a, b]) => el("li", {}, el("span", { class: "name" }, (a ?? b).payload.action.target), side(a), side(b)))) : "");
}
$("other").addEventListener("change", compare);
opened.replay = showReplay;
changed.replay = showReplay;
window.addEventListener("hashchange", () => { if (location.hash !== "#replay") place = null; });

/* Policy */

let loaded = null;
let checking = null;

async function loadPolicy() {
  // An unsaved draft is kept, also one begun while this loads.
  const isDraft = () => $("source").value !== (loaded?.text ?? "");
  if (isDraft()) return;
  let found;
  try {
    found = await call("/api/policy");
  } catch (error) {
    notice($("policy-file"), "BLOCK", error.message);
    return;
  }
  if (loaded && isDraft()) return;
  loaded = found;
  $("policy-file").textContent = loaded.can_save ? `${loaded.file}, added to the ${loaded.preset} rules` : `No policy_file is configured, so this can only be tried out`;
  $("source").value = loaded.text;
  $("source").readOnly = !may("simulate");
  showFindings(loaded.check);
}

function showFindings({ valid, findings }) {
  const lines = findings.split("\n").filter(Boolean);
  const wrong = new Set();
  $("findings").replaceChildren(...lines.map((line) => {
    const [, row, column, text] = /^(\d+):(\d+): (.*)$/.exec(line) ?? [];
    if (!row) return el("li", {}, line);
    if (!text.startsWith("warning: ")) wrong.add(Number(row));
    return el("li", {}, el("button", { onclick: () => jump(Number(row), Number(column)) }, el("code", {}, `${row}:${column}`), text));
  }));
  const source = $("source");
  $("lines").replaceChildren(...source.value.split("\n").flatMap((_, i) => [wrong.has(i + 1) ? el("b", {}, i + 1) : String(i + 1), "\n"]));
  $("lines").scrollTop = source.scrollTop;
  const isChanged = source.value !== loaded?.text;
  notice($("findings-status"), valid ? "ALLOW" : "BLOCK", valid ? (isChanged ? "Valid, not saved" : "Valid") : "Does not compile");
  $("simulate").disabled = !valid;
  $("save").disabled = !valid || !isChanged || !loaded?.can_save;
}

function jump(row, column) {
  const source = $("source");
  const before = source.value.split("\n").slice(0, row - 1).join("\n").length + (row > 1 ? 1 : 0);
  source.focus();
  // Columns count characters, positions count UTF-16 units.
  const line = [...(source.value.split("\n")[row - 1] ?? "")];
  const at = before + line.slice(0, column - 1).join("").length;
  source.setSelectionRange(at, at + (line[column - 1]?.length ?? 0));
}

$("source").addEventListener("scroll", () => { $("lines").scrollTop = $("source").scrollTop; });
$("source").addEventListener("input", () => {
  clearTimeout(checking);
  $("simulate").disabled = $("save").disabled = true;
  checking = setTimeout(async () => {
    const text = $("source").value;
    try {
      const found = await call("/api/policy/check", { text });
      if (text === $("source").value) showFindings(found);
    } catch (error) {
      notice($("findings-status"), "BLOCK", error.message);
    }
  }, 250);
});

$("simulate").addEventListener("click", async () => {
  $("simulate").disabled = true;
  $("changes").replaceChildren(el("p", { class: "note" }, "Making every recorded decision again."));
  try {
    const report = await inTurn(() => call("/api/policy/simulate", { text: $("source").value }));
    const many = report.changes.length;
    const share = el("i", {});
    share.style.transform = `scaleX(${report.decisions ? many / report.decisions : 0})`;
    $("changes").replaceChildren(
      el("p", { class: "figure" }, el("b", {}, number.format(many)), ` of ${number.format(report.decisions)} decisions`),
      el("span", { class: "bar-line" }, share),
      many ? el("ol", { class: "changes" }, ...report.changes.slice(0, MAX_ROWS).map((change) => el("li", {},
        el("button", { onclick: () => openMoment(change.sequence), title: "Open in the replay" },
          el("span", { class: "turn" }, mark(change.from), el("span", {}, WORDS[change.from]), el("span", { "aria-label": "becomes" }, "→"), mark(change.to), el("span", {}, WORDS[change.to])),
          el("span", { class: "name" }, change.target), el("small", {}, because(change.reason))))))
        : el("p", { class: "note" }, "Every decision stays as it was."));
  } catch (error) {
    $("changes").replaceChildren(el("p", { class: "problem" }, `Not simulated: ${error.message}.`));
  }
  $("simulate").disabled = false;
});

$("save").addEventListener("click", async () => {
  const text = $("source").value;
  $("save").disabled = true;
  try {
    const { sha256 } = await call("/api/policy/save", { text, replaces: loaded.sha256 });
    Object.assign(loaded, { text, sha256 });
    notice($("findings-status"), "ALLOW", "Saved. It applies to gateways that start from now on.");
  } catch (error) {
    notice($("findings-status"), "BLOCK", `Not saved: ${error.message}.`);
    $("save").disabled = false;
  }
});
opened.policy = loadPolicy;

/* Sandbox */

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

async function showSandbox() {
  showRuns();
  $("sandbox-status").textContent = "Asking the sandbox.";
  let shown;
  try {
    shown = await call("/api/sandbox");
  } catch (error) {
    notice($("sandbox-status"), "BLOCK", error.message);
    return;
  }
  if (!shown.sandbox) {
    $("sandbox-status").textContent = "";
    $("rules").replaceChildren(el("p", { class: "empty" }, "No workspace is configured, so the gateway runs no commands."));
    return;
  }
  const { limits, rules, refused, sandbox, environment } = shown;
  notice($("sandbox-status"), refused ? "BLOCK" : "ALLOW", refused ? "This host cannot enforce it" : "This host can enforce all of it");
  const list = (items) => el("ol", { class: "paths" }, ...items.map((item) => el("li", {}, item)));
  const cell = (name, ...content) => el("div", {}, el("h3", {}, name), ...content);
  const limit = (name, value) => cell(name, el("p", { class: "figure" }, el("b", {}, value)));
  $("rules").replaceChildren(el("div", { class: "cells" },
    limit("Memory", size(limits.memory_bytes)), limit("Processes", number.format(limits.max_processes)),
    limit("Processors", number.format(limits.cpu_millis_per_second / 1000)), limit("Time", seconds(limits.wall_clock_ms))),
  el("div", { class: "cells wide" },
    cell("Can write", list(rules?.writable ?? [])), cell("Can read", list(rules?.readable ?? [])),
    cell("Network", el("p", {}, rules?.connect ? `Only the proxy at ${rules.connect}` : "None"), el("h3", {}, "Environment"), el("p", {}, environment.join(", ") || "Only a fixed PATH"),
      el("h3", {}, "Program"), el("p", { class: "value" }, sandbox))),
  rules ? el("details", { class: "calls" }, el("summary", {}, `${number.format(rules.system_calls.length)} system calls allowed, all others fail`), el("p", { class: "value" }, rules.system_calls.join("  "))) : "",
  refused ? el("p", { class: "problem" }, refused) : "");
}

function fill(id, found) {
  $(id).replaceChildren(...found.slice(-100).reverse().map((event) => row(event, false)));
  for (const node of $(id).children) node.hidden = false;
  $(id).hidden = !found.length;
  $(`${id}-empty`).hidden = found.length > 0;
}

let shownRuns = -1;
function showRuns() {
  // Rows that are open stay so while nothing is new.
  const last = events.at(-1)?.n ?? -1;
  if (last === shownRuns) return;
  shownRuns = last;
  fill("runs", events.filter((event) => event.kind === "sandbox_ran"));
  fill("egress", events.filter((event) => event.kind === "decision" && event.payload.action.operation === "http_request"));
}
opened.sandbox = showSandbox;
changed.sandbox = showRuns;

/* People */

const RIGHTS = {
  answer: "Approve and deny", stop: "Stop sessions", simulate: "Try out a policy",
  edit_policy: "Save the policy", replay: "Read the recording", manage_people: "Give roles",
};

async function showPeople() {
  let known;
  try {
    known = await call("/api/people");
  } catch {
    return; // The next poll says that the connection is lost.
  }
  $("me").textContent = `You are ${me.name}, ${me.role}`;
  $("add").hidden = !known.links;
  const choice = (selected) => known.roles.map(({ role }) => el("option", { value: role, selected: role === selected }, role));
  if (!$("role").children.length) $("role").append(...choice("approver"));
  // An open choice stays open.
  if (!$("people").contains(document.activeElement)) {
    $("people").replaceChildren(...known.people.map(({ name, role, is_operator: isOperator, has_account: hasAccount }) => {
      const canChange = may("manage_people") && !isOperator;
      const pick = hasAccount ? el("span", {}, `${role}, by group`) : canChange && known.links ? el("select", { "aria-label": `Role of ${name}`, onchange: () => changeRole(name, pick.value) }, ...choice(role)) : el("span", {}, role);
      return el("div", { class: "person" }, el("b", {}, name), pick,
        canChange ? el("button", { class: "act", "aria-label": `${hasAccount ? "Sign out" : "Remove"} ${name}`, onclick: () => changeRole(name, null, hasAccount) }, hasAccount ? "Sign out" : "Remove") : el("span", { class: "note" }, isOperator ? "has the key" : ""));
    }));
  }
  const rights = Object.keys(RIGHTS);
  $("roles").replaceChildren(
    el("thead", {}, el("tr", {}, el("td", {}), ...known.roles.map(({ role }) => el("th", { scope: "col" }, role)))),
    el("tbody", {}, el("tr", {}, el("th", { scope: "row" }, "See decisions and the log"), ...known.roles.map(() => el("td", {}, mark("ALLOW"), el("span", { class: "unseen" }, "yes")))),
      ...rights.map((right) => el("tr", {}, el("th", { scope: "row" }, RIGHTS[right]),
        ...known.roles.map(({ may: allowed }) => el("td", {}, allowed.includes(right) ? mark("ALLOW") : "", el("span", { class: "unseen" }, allowed.includes(right) ? "yes" : "no")))))));
}

async function changeRole(name, role, hasAccount) {
  $("invitation").hidden = true;
  try {
    const { token } = await call("/api/people", { name, role });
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

$("add").addEventListener("submit", (event) => {
  event.preventDefault();
  changeRole($("name").value, $("role").value);
});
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
opened.people = showPeople;
changed.people = showPeople;

/* Start */

openView(location.hash.slice(1));
streamEmpty();
countWaiting();
(async function follow() {
  if (!document.hidden) await poll();
  setTimeout(follow, POLL_MS);
})();
document.addEventListener("visibilitychange", () => { if (!document.hidden) poll(); });
