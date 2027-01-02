"use strict";
// Many gateways on one page. As in shared.js, nothing from a log is ever
// markup.

const POLL_MS = 5000;
const SIGNED_OUT = "Signed out";
const STATES = {
  ok: ["ALLOW", "Verified"],
  stale: ["CONFIRM", "Out of date"],
  waiting: ["read", "Nothing collected yet"],
  unreadable: ["BLOCK", "Not readable"],
  tampered: ["BLOCK", "Tampered with"],
  broken: ["BLOCK", "Does not verify"],
};
const ALERTS = {
  unreadable: "cannot be read. Nothing from it is counted or found.",
  tampered: "no longer continues what was collected before. What is shown ends at the last good transfer.",
  broken: "does not verify. Nothing from it is counted or found.",
};
const stamp = new Intl.DateTimeFormat(undefined, { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
const moment = new Intl.DateTimeFormat(undefined, { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", hour12: false });
const count = (n) => (n == null ? "–" : number.format(n));
const time = (us) => (us == null ? "–" : `${number.format(us < 10000 ? Math.round(us / 10) / 100 : Math.round(us / 1000))} ms`);

/* What is shown */

const wanted = { tenant: "", gateway: "", last: "86400" };
let fleet = null;
let failure = "";

function ask(path, more = {}) {
  const given = Object.entries({ ...wanted, ...more }).filter(([, value]) => value);
  return call(`${path}?${new URLSearchParams(given)}`);
}

function press(buttons, chosen) {
  for (const button of buttons) button.setAttribute("aria-pressed", button === chosen);
}

function changed() {
  load();
  if (visible("search")) find();
}

for (const name of ["tenant", "gateway"]) {
  $(name).addEventListener("change", () => {
    wanted[name] = $(name).value;
    if (name === "tenant") wanted.gateway = "";
    session = null;
    changed();
  });
}
const times = [...document.querySelectorAll("[data-last]")];
for (const button of times) {
  button.addEventListener("click", () => {
    wanted.last = button.dataset.last;
    press(times, button);
    changed();
  });
}

function fill(select, all, names, chosen) {
  const options = JSON.stringify(names);
  if (select.dataset.options !== options) {
    select.dataset.options = options;
    select.replaceChildren(el("option", { value: "" }, all), ...names.map((name) => el("option", { value: name }, name)));
  }
  select.value = chosen;
}

/* Overview */

function bars() {
  return el("div", { class: "bars", "aria-hidden": "true" });
}

// Kept from one answer to the next, so that the bars grow from where they are.
function draw(node, slots, since, until) {
  if (!node.children.length) node.append(...slots.map(() => el("span", {}, el("i"), el("i"), el("i"))));
  const most = Math.max(1, ...slots.map(([allowed, held, blocked]) => allowed + held + blocked));
  const step = (until - since) / slots.length;
  for (const [index, slot] of slots.entries()) {
    const part = node.children[index];
    const [allowed, held, blocked] = slot.map((n) => number.format(n));
    part.title = `${moment.format(since + index * step)} to ${moment.format(since + (index + 1) * step)}\n${allowed} allowed, ${held} held, ${blocked} blocked`;
    // A single one still has to be seen.
    for (const [kind, n] of slot.entries()) part.children[kind].style.height = n ? `max(2px, ${(n / most) * 92}%)` : "0";
  }
}

const rows = new Map();

function gatewayRow() {
  const cell = (label, style = "count-of") => {
    const value = el("span", {});
    return { value, node: el("div", { role: "cell", class: style }, el("span", { class: "label" }, label), value) };
  };
  const name = el("button", { onclick: () => lookAt(name.textContent) });
  const state = el("div", { role: "cell", class: "state" });
  const cells = [cell("Decisions"), cell("Blocked"), cell("Held"), cell("Waiting"), cell("Median, 99 %", "count-of times")];
  const activity = bars();
  const detail = el("p", { class: "detail-line", role: "cell", hidden: true });
  const node = el("div", { class: "gateway", role: "row" }, el("h3", { role: "cell" }, name), state, ...cells.map((c) => c.node), el("div", { role: "cell", class: "activity" }, activity), detail);
  let shownState = "";
  return {
    node,
    update(about) {
      const [kind, word] = STATES[about.state];
      const metrics = about.state === "waiting" ? null : about.metrics;
      name.textContent = about.name;
      name.title = `Show the events of ${about.name}`;
      const contact = about.contact ? `contact ${age(fleet.now - about.contact)}` : "no contact yet";
      if (shownState !== word + contact) state.replaceChildren(el("span", { class: "verdict" }, mark(kind), word), el("small", {}, contact));
      shownState = word + contact;
      const values = [metrics?.decisions, metrics?.blocked, metrics?.held, metrics?.waiting].map(count);
      values.push(metrics?.p50_us == null ? "–" : `${time(metrics.p50_us)}, ${time(metrics.p99_us)}`);
      for (const [index, value] of values.entries()) cells[index].value.textContent = value;
      draw(activity, metrics?.slots ?? Array.from({ length: 24 }, () => [0, 0, 0]), fleet.since, fleet.now);
      node.classList.toggle("bad", kind === "BLOCK");
      detail.hidden = !about.detail;
      detail.textContent = about.detail ?? "";
    },
  };
}

const TITLES = ["Gateway", "State", "Decisions", "Blocked", "Held", "Waiting", "Median, 99 %", "Activity"];

function showTenants() {
  const shown = new Set();
  const sections = fleet.tenants.map(({ name, metrics, gateways }) => {
    const key = `tenant ${name}`;
    if (!rows.has(key)) {
      const sum = el("p", { class: "note" });
      const list = el("div", { class: "gateways", role: "table", "aria-label": `Gateways of ${name}` });
      rows.set(key, { sum, list, node: el("section", { class: "tenant" }, el("div", { class: "head" }, el("h2", {}, name), sum), list) });
    }
    const section = rows.get(key);
    section.sum.textContent = `${count(metrics.decisions)} decisions, ${count(metrics.blocked)} blocked, ${count(metrics.waiting)} waiting for a person`;
    const lines = gateways.map((about) => {
      if (!rows.has(about.name)) rows.set(about.name, gatewayRow());
      shown.add(about.name);
      const line = rows.get(about.name);
      line.update(about);
      return line.node;
    });
    const names = gateways.map((g) => g.name).join();
    if (section.names !== names) section.list.replaceChildren(el("div", { class: "titles", role: "row" }, ...TITLES.map((title) => el("span", { role: "columnheader" }, title))), ...lines);
    section.names = names;
    return section.node;
  });
  const old = [...$("tenants").children];
  if (old.length !== sections.length || old.some((node, index) => node !== sections[index])) $("tenants").replaceChildren(...sections);
}

function showOverview() {
  const { total, since, now } = fleet;
  const gateways = fleet.tenants.flatMap((tenant) => tenant.gateways);
  $("summary").hidden = !gateways.length;
  $("fleet-empty").hidden = gateways.length > 0;
  const share = (n) => (total.decisions ? `${number.format(Math.round((n / total.decisions) * 1000) / 10)} % of all` : "none asked");
  const texts = {
    decisions: count(total.decisions), rate: `${count(total.allowed)} allowed`,
    blocked: count(total.blocked), "blocked-share": share(total.blocked),
    held: count(total.held), waiting: `${count(total.waiting)} waiting for a person`,
    approved: count(total.approved), denied: `${count(total.denied)} denied`,
    typical: time(total.p50_us), slowest: total.p99_us == null ? "not measured" : `99 % within ${time(total.p99_us)}`,
    from: moment.format(since),
  };
  for (const [id, text] of Object.entries(texts)) $(id).textContent = text;
  draw($("timeline"), total.slots, since, now);
  const alerts = gateways.filter(({ state }) => ALERTS[state]).map(({ name, state }) => el("p", { class: "notice" }, mark("BLOCK"), el("span", {}, `The log of ${name} ${ALERTS[state]}`)));
  if (fleet.own_log) alerts.push(el("p", { class: "notice" }, mark("BLOCK"), el("span", {}, `The log of this page does not verify, so nobody but the operator gets in: ${fleet.own_log}`)));
  // The same text is not announced again.
  const text = alerts.map((alert) => alert.textContent).join("\n");
  if ($("alerts").dataset.text !== text) $("alerts").replaceChildren(...alerts);
  $("alerts").dataset.text = text;
  showTenants();
}

function lookAt(name) {
  wanted.gateway = name;
  session = null;
  $("gateway").value = name;
  location.hash = "search";
  load();
}

/* Search */

let session = null;
let verdict = "";
let next = null;
let turn = 0;

const verdicts = [...document.querySelectorAll("[data-verdict]")];
for (const button of verdicts) {
  button.addEventListener("click", () => {
    verdict = button.dataset.verdict;
    press(verdicts, button);
    find();
  });
}
$("find").addEventListener("submit", (event) => { event.preventDefault(); find(); });
$("further").addEventListener("click", () => find(true));

function foundRow(event) {
  const node = row(event, false);
  const summary = node.firstChild;
  summary.querySelector("time").textContent = stamp.format(event.time);
  summary.querySelector(".verdict").after(el("span", { class: "where", title: `${event.tenant}, ${event.gateway}` }, event.gateway));
  node.addEventListener("toggle", () => {
    const inside = node.querySelector(".inside");
    if (!node.open || !inside || inside.dataset.done) return;
    inside.dataset.done = "yes";
    const place = facts({ Tenant: event.tenant, Gateway: event.gateway, Log: event.log === "gateway" ? null : "the approver's", Time: new Date(event.time).toISOString() });
    const past = el("div", { class: "past", "aria-live": "polite" });
    const about = fleet?.tenants.flatMap((t) => t.gateways).find((g) => g.name === event.gateway);
    const hasRecording = event.log === "gateway" && about?.has_recording;
    const buttons = [
      event.session && !session ? el("button", { class: "act", onclick: () => openSession(event) }, "Show its session") : null,
      hasRecording && may("replay") ? el("button", { class: "act", onclick: () => recall(event, past) }, "Replay what was known") : null,
    ].filter(Boolean);
    inside.append(place, buttons.length ? el("div", { class: "actions" }, ...buttons) : "", ...(about?.has_control ? controls(event) : []), past);
  });
  return node;
}

/* The gateway itself decides whether it does what is asked here. */

function controls(event) {
  const status = el("p", { class: "note", role: "status" });
  const { decision, action } = event.payload;
  // Nobody can approve what they cannot see.
  const offered = [["Deny", "deny", "act"], ["Approve once", "approve", "act primary"]].slice(0, event.payload.privacy ? 1 : 2);
  const answers = !event.waiting || !may("answer") ? [] : offered.map(([label, answer, style]) =>
    el("button", { class: style, "aria-label": `${label}: ${action.target}`, onclick: () => respond(answer) }, label));
  const stop = !event.session || !may("stop") ? null : el("button", { class: "act", onclick: end, onblur: () => { if (!stop.disabled) hesitate(); } }, "Stop session");
  const buttons = [...answers, stop].filter(Boolean);
  let isSure = false;

  function hesitate() {
    if (!isSure) return;
    isSure = false;
    stop.textContent = "Stop session";
    stop.classList.remove("primary");
    status.replaceChildren();
  }

  async function pass(path, body, used, done) {
    for (const button of buttons) button.disabled = true;
    status.className = "note";
    status.textContent = `Asking ${event.gateway}.`;
    try {
      const result = await call(path, { gateway: event.gateway, ...body });
      for (const button of used) button.remove();
      status.replaceChildren(...done(result));
      load();
    } catch (error) {
      status.className = "problem";
      status.textContent = `Not confirmed: ${error.message}.`;
    }
    for (const button of buttons) button.disabled = false;
  }

  function respond(answer) {
    pass("/api/answer", { decision_id: decision.decision_id, action_digest: decision.action_digest, answer }, answers, ({ minutes }) => (answer === "approve"
      ? [mark("ALLOW"), `Approved. The agent can repeat this action once within ${minutes} min.`]
      : [mark("BLOCK"), "Denied. This action stays blocked for the rest of the session."]));
  }

  async function end() {
    if (!isSure) {
      isSure = true;
      stop.textContent = "Stop for good";
      stop.classList.add("primary");
      status.className = "note";
      status.replaceChildren(mark("CONFIRM"), `Everything the agents of ${event.session} still ask for will be refused. This cannot be undone.`);
      return;
    }
    await pass("/api/stop", { session: event.session }, buttons, () => [mark("BLOCK"), "Stopped. The gateway refuses everything its agents still ask for."]);
    isSure = false;
    stop.textContent = "Stop session";
    stop.classList.remove("primary");
  }

  return buttons.length ? [el("div", { class: "actions control" }, ...buttons), status] : [];
}

async function recall(event, past) {
  past.replaceChildren(el("p", { class: "note" }, "Making the decisions again up to this event."));
  try {
    past.replaceChildren(...known(await call("/api/moment", { gateway: event.gateway, sequence: event.sequence })));
  } catch (error) {
    past.replaceChildren(el("p", { class: "problem" }, `Not available: ${error.message}.`));
  }
}

function openSession(event) {
  session = { id: event.session, gateway: event.gateway };
  $("text").value = "";
  verdict = "";
  press(verdicts, verdicts[0]);
  find();
  scrollTo(0, 0);
}

async function find(isMore = false) {
  const own = ++turn;
  const isWaiting = verdict === "WAITING";
  const more = { text: $("text").value.trim(), verdict: isWaiting ? "" : verdict, before: isMore ? next : "" };
  // Like their number, whenever they were asked.
  if (isWaiting) Object.assign(more, { waiting: "true", last: "" });
  if (session) Object.assign(more, { session: session.id, gateway: session.gateway, last: "" });
  $("session").hidden = !session;
  if (session) $("session").replaceChildren(mark("read"), el("span", {}, `Everything in session ${session.id} of ${session.gateway}, at any time`), el("button", { onclick: () => { session = null; find(); } }, "Show all sessions"));
  $("further").disabled = true;
  let answer;
  try {
    answer = await ask("/api/search", more);
  } catch (error) {
    if (own !== turn) return;
    notice($("left-out"), "BLOCK", `Not searched: ${error.message}.`);
    $("further").disabled = false;
    return;
  }
  // Somebody asked for something else in the meantime.
  if (own !== turn) return;
  if (!isMore) { events.length = 0; $("found").replaceChildren(); }
  events.push(...answer.events);
  for (const event of answer.events) if (event.kind === "input_observed") sources.set(event.payload.span_id, event.payload);
  $("found").append(...answer.events.map(foundRow));
  next = answer.next;
  const many = answer.left_out.length > 1;
  notice($("left-out"), "BLOCK", answer.left_out.length ? `Not searched: ${answer.left_out.join(", ")}. The ${many ? "logs do" : "log does"} not verify or cannot be read.` : "");
  const back = next ? `, back to ${stamp.format(Number(next.split(".")[0]))}` : "";
  $("found-status").textContent = events.length ? `${number.format(events.length)} ${events.length === 1 ? "event" : "events"}${back}` : `Nothing found${back}`;
  $("further").hidden = !next;
  $("further").disabled = false;
  $("further").textContent = answer.events.length ? "Show older" : "Search further back";
}
opened.search = () => find();

/* Access */

const RIGHTS = { answer: "Approve and deny", stop: "Stop sessions", replay: "Replay from a recording", manage_people: "Give access to their tenants" };

let arePeopleMissing = false;
async function showPeople() {
  let known;
  try {
    known = await call("/api/people");
    arePeopleMissing = false;
  } catch {
    arePeopleMissing = true; // The next poll asks again.
    return;
  }
  $("me").textContent = `You are ${me.name}, ${me.role}`;
  const mayManage = may("manage_people");
  $("add").hidden = !mayManage || !known.links;
  const choice = (selected) => known.roles.map(({ role }) => el("option", { value: role, selected: role === selected }, role));
  if (!$("role").children.length) $("role").append(...choice("auditor"));
  const tenants = Object.keys(fleet?.choices ?? {});
  if ($("choices").dataset.names !== tenants.join()) {
    $("choices").dataset.names = tenants.join();
    $("choices").replaceChildren(...tenants.map((name) => el("label", {}, el("input", { type: "checkbox", name: "tenant", value: name }), name)));
  }
  $("people").replaceChildren(...known.people.map(({ name, role, tenants: sees, is_operator: isOperator, has_account: hasAccount }) => {
    const canChange = mayManage && !isOperator;
    const pick = hasAccount ? el("span", {}, `${role}, by group`) : canChange && known.links ? el("select", { "aria-label": `Role of ${name}`, onchange: () => changeRole(name, pick.value, { tenants: sees }) }, ...choice(role)) : el("span", {}, role);
    return el("div", { class: "person" }, el("b", {}, name, el("small", {}, isOperator ? "all tenants" : sees.join(", "))), pick,
      canChange ? el("button", { class: "act", "aria-label": `${hasAccount ? "Sign out" : "Remove"} ${name}`, onclick: () => changeRole(name, null, {}, hasAccount) }, hasAccount ? "Sign out" : "Remove") : el("span", { class: "note" }, isOperator ? "has the key" : ""));
  }));
  const line = (title, allowed) => el("tr", {}, el("th", { scope: "row" }, title), ...known.roles.map((role) => el("td", {}, allowed(role) ? mark("ALLOW") : "", el("span", { class: "unseen" }, allowed(role) ? "yes" : "no"))));
  $("roles").replaceChildren(
    el("thead", {}, el("tr", {}, el("td", {}), ...known.roles.map(({ role }) => el("th", { scope: "col" }, role)))),
    el("tbody", {}, line("See and search their tenants", () => true), ...Object.entries(RIGHTS).filter(([right]) => known.roles.some((role) => role.may.includes(right))).map(([right, title]) => line(title, (role) => role.may.includes(right)))));
}

$("add").addEventListener("submit", (event) => {
  event.preventDefault();
  const tenants = [...$("choices").querySelectorAll(":checked")].map((box) => box.value);
  if (!tenants.length) notice($("people-status"), "BLOCK", "Choose at least one tenant that they may see.");
  else changeRole($("name").value, $("role").value, { tenants });
});
opened.access = showPeople;

/* Updates */

function showState() {
  const states = fleet?.tenants.flatMap((tenant) => tenant.gateways).map(({ state }) => state) ?? [];
  const good = states.filter((state) => state === "ok").length;
  const isBad = Boolean(failure) || states.some((state) => ALERTS[state]);
  const kind = isBad ? "BLOCK" : !states.length ? "read" : good < states.length ? "CONFIRM" : "ALLOW";
  $("chain").classList.toggle("broken", isBad);
  $("chain").replaceChildren(mark(kind), el("span", {}, failure || `${number.format(good)} of ${number.format(states.length)} verified`), failure === SIGNED_OUT ? el("a", { href: "/" }, "Sign in") : "");
}

let loading = 0;
async function load() {
  const own = ++loading;
  try {
    const found = await ask("/api/fleet");
    if (own !== loading) return;
    fleet = found;
    ({ csrf } = found);
    clockSkew = found.now - Date.now();
    const isNew = JSON.stringify(me) !== JSON.stringify(found.me);
    me = found.me;
    failure = "";
    const { choices } = found;
    fill($("tenant"), "All", Object.keys(choices), wanted.tenant);
    fill($("gateway"), "All", Object.entries(choices).flatMap(([tenant, names]) => (!wanted.tenant || tenant === wanted.tenant ? names : [])), wanted.gateway);
    showOverview();
    if ((isNew || arePeopleMissing) && visible("access")) showPeople();
  } catch (error) {
    if (own !== loading) return;
    // Either was taken away since it was chosen.
    if (error.message.startsWith("there is no such") && (wanted.tenant || wanted.gateway)) {
      wanted.tenant = wanted.gateway = "";
      return load();
    }
    failure = error.message === "the answer was 401" ? SIGNED_OUT : "Disconnected";
  }
  showState();
}

const showFilters = () => { $("filters").hidden = visible("access"); };
window.addEventListener("hashchange", showFilters);
openView(location.hash.slice(1));
showFilters();
(async function follow() {
  if (!document.hidden) await load();
  setTimeout(follow, POLL_MS);
})();
document.addEventListener("visibilitychange", () => { if (!document.hidden) load(); });
