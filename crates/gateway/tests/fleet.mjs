// The fleet page in Chrome, as fleet_page.rs filled it:
//   node fleet.mjs CHROME URL [FOLDER FOR SCREENSHOTS]
import { address, check, click, folder, GATE, inspect, look, open, press, problems, run, send, SIZES, type, until, use, wait } from "./browser.mjs";
import { writeFileSync } from "node:fs";
import { join } from "node:path";

const READY = {
  overview: `document.querySelectorAll(".gateway").length === 7 && document.querySelectorAll(".gateway.bad").length === 2 && $("alerts").children.length === 2`,
  search: `$("found").children.length > 10 && $("found-status").textContent`,
  access: `$("people").children.length > 0 && $("roles").children.length > 0 && $("choices").children.length === 3`,
};
const stateOf = (name) => `[...document.querySelectorAll(".gateway")].find((row) => row.querySelector("h3").textContent === "${name}").querySelector(".verdict").textContent`;
const equal = async (expression, expected) => {
  const found = await run(expression);
  if (found !== expected) problems.push(`${expression} is ${JSON.stringify(found)}, not ${JSON.stringify(expected)}`);
};
const choose = (id, value) => run(`$("${id}").value = "${value}"; $("${id}").dispatchEvent(new Event("change"))`);

await check(async () => {
  const operator = await open(address);
  await until(`document.readyState === "complete" && typeof fleet === "object" && ${READY.overview}`, "loading");
  for (const [name, width, height] of SIZES) {
    await send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: name === "mobile" });
    for (const theme of ["light", "dark"]) {
      await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: theme }, { name: "prefers-reduced-motion", value: "reduce" }] });
      for (const view of Object.keys(READY)) {
        await run(`location.hash = "${view}"`);
        if (!(await until(READY[view], `${view} at ${name}`))) continue;
        if (view === "search") await run(`$("found").querySelectorAll("details").forEach((row, i) => { row.open = i % 5 === 0; })`);
        await wait(100);
        for (const problem of await run(`(${inspect})()`)) problems.push(`${view}, ${name}, ${theme}: ${problem}`);
        if (folder) {
          const { data } = await send("Page.captureScreenshot", { captureBeyondViewport: true });
          writeFileSync(join(folder, `fleet-${view}-${name}-${theme}.png`), Buffer.from(data, "base64"));
        }
      }
    }
  }
  if (await run(`getComputedStyle(document.querySelector(".bars i")).transitionDuration`) !== "0s") problems.push("moves although reduced motion is asked for");

  // Every gateway says how far it can be relied on.
  await run(`location.hash = "overview"`);
  await equal(stateOf("berlin"), "Verified");
  await equal(stateOf("rewritten"), "Tampered with");
  await equal(stateOf("a-gateway-with-a-long-name"), "Does not verify");
  await equal(stateOf("forgotten"), "Out of date");
  await equal(stateOf("not-there-yet"), "Nothing collected yet");
  await equal(`$("chain").textContent`, "3 of 7 verified");
  await equal(`$("decisions").textContent`, "76");

  // The tenant leads to its gateways and its numbers.
  await choose("tenant", "globex");
  await until(`document.querySelectorAll(".gateway").length === 3 && $("decisions").textContent === "20"`, "choosing a tenant");
  await equal(`[...$("gateway").options].map((o) => o.value).join()`, ",a-gateway-with-a-long-name,forgotten,osaka");
  await choose("tenant", "");
  await click(`[data-last="3600"]`);
  await until(`document.querySelectorAll(".gateway").length === 7 && new URLSearchParams({ ...wanted }).get("last") === "3600"`, "choosing a time");
  await run(`document.querySelector(".gateway h3 button").focus()`);
  const first = await run(`document.activeElement.textContent`);
  await run(`load()`);
  await equal(`document.activeElement.textContent`, first);
  await click(".gateway h3 button");
  await until(`visible("search") && [...document.querySelectorAll(".where")].length && [...document.querySelectorAll(".where")].every((n) => n.textContent === $("gateway").value)`, "opening the events of a gateway");
  await choose("gateway", "");

  // Search across gateways, by text and decision, and further back.
  await until(`$("found").children.length === 50 && !$("further").hidden && $("left-out").textContent.includes("a-gateway-with-a-long-name")`, "the first part of all events");
  await click("#further");
  await until(`$("found").children.length === 100`, "the next part");
  await type("text", "PAYMENTS.example");
  await run(`$("find").requestSubmit()`);
  await until(`$("found").children.length === 19 && $("further").hidden`, "a search");
  await equal(`new Set([...document.querySelectorAll(".where")].map((n) => n.textContent)).size`, 5);
  await click(`[data-verdict="ALLOW"]`);
  await until(`$("found").children.length === 0 && $("found-status").textContent === "Nothing found"`, "a search without a result");
  await click(`[data-verdict="BLOCK"]`);
  await choose("gateway", "berlin");
  await until(`$("found").children.length === 9`, "the blocked events of one gateway");

  // What was known at an event, and all of its session.
  await run(`$("found").firstChild.open = true`);
  await until(`$("found").querySelectorAll(".actions:not(.control) .act").length === 2`, "what can be done with an event");
  await click(".actions .act:nth-child(2)");
  await until(`$("found").querySelector(".past .why")`, "a replay");
  await click(".actions .act:nth-child(1)");
  await until(`!$("session").hidden && $("found").children.length === 6`, "the whole session");
  await click("#session button");
  await until(`$("session").hidden && $("found").children.length > 10`, "leaving the session");

  // Held actions are answered, and a session stopped, where the gateway takes it.
  const waiting = `$("found").children.length && [...document.querySelectorAll(".row")].every((row) => row.dataset.type === "CONFIRM")`;
  await click(`[data-verdict="WAITING"]`);
  await until(waiting, "the actions that wait");
  const count = await run(`$("found").children.length`);
  const said = (text) => `$("found").firstChild.querySelector(".control + p")?.textContent.startsWith("${text}")`;
  await run(`$("found").firstChild.open = true`);
  await until(`$("found").firstChild.querySelectorAll(".control .act").length === 3`, "the ways to answer");
  await run(`[...$("found").firstChild.querySelectorAll(".control .act")].at(-1).focus()`);
  await run(`document.activeElement.click()`);
  await until(said("Everything the agents of"), "a word before a session ends");
  await look("fleet-answer");
  await run(`document.activeElement.blur()`);
  await equal(`$("found").firstChild.querySelector(".control").textContent`, "DenyApprove onceStop session");
  for (const [button, answer] of [["Approve once", "Approved."], ["Deny", "Denied."]]) {
    await run(`$("found").firstChild.open = true`);
    await until(`$("found").firstChild.querySelectorAll(".control .act").length === 3`, "the ways to answer");
    await run(`[...$("found").firstChild.querySelectorAll(".control .act")].find((b) => b.textContent === "${button}").click()`);
    await until(said(answer), `the answer to ${button}`);
    await equal(`$("found").firstChild.querySelector(".control").textContent`, "Stop session");
    await run(`find()`);
    await until(`${waiting} && $("found").children.length === ${count - (button === "Deny" ? 2 : 1)}`, "one less that waits");
  }
  await run(`$("found").firstChild.open = true`);
  await until(`$("found").firstChild.querySelector(".control")`, "the way to stop");
  for (const _ of [1, 2]) await run(`[...$("found").firstChild.querySelectorAll(".control .act")].at(-1).click()`);
  await until(said("Stopped."), "stopping a session");
  await look("fleet-stopped");
  await choose("gateway", "lagos");
  await until(`${waiting} && $("found").querySelector(".where").textContent === "lagos"`, "the actions that wait elsewhere");
  await run(`$("found").firstChild.open = true`);
  await until(`$("found").firstChild.querySelector(".inside")?.dataset.done`, "an event of another gateway");
  await equal(`Boolean($("found").querySelector(".control"))`, false);

  // The tabs with the keyboard alone.
  await run(`location.hash = "overview"; $("tab-overview").focus()`);
  for (const view of ["search", "access"]) {
    await press("ArrowRight");
    if (!(await run(`visible("${view}") && document.activeElement.id === "tab-${view}"`))) problems.push(`the arrow keys do not lead to ${view}`);
  }

  // A request that fails once is made again.
  await until(READY.access, "the access view");
  await run(`{
    const real = window.fetch;
    window.fetch = (path, ...more) => {
      if (path !== "/api/people") return real(path, ...more);
      window.fetch = real;
      return Promise.reject(new TypeError("Failed to fetch"));
    };
    $("people").replaceChildren();
    showPeople();
  }`);
  await until(READY.access, "the access view after a failed request");

  // Somebody gets one tenant, and sees nothing of the others.
  await type("name", "sam");
  await click("#add button");
  await until(`$("people-status").textContent.includes("at least one tenant")`, "asking for a tenant");
  await click(`#choices input[value="globex"]`);
  await click("#add button");
  await until(`!$("invitation").hidden && $("people").textContent.includes("sam")`, "giving access");
  for (const problem of await run(`(${inspect})()`)) problems.push(`invitation: ${problem}`);
  const sam = await open(await run(`$("link").value`), true);
  await until(`document.readyState === "complete" && typeof fleet === "object" && fleet && me.name === "sam"`, "signing in");
  await until(`document.querySelectorAll(".gateway").length === 3`, "the tenant of an auditor");
  await equal(`[...$("tenant").options].map((o) => o.value).join()`, ",globex");
  for (const view of ["search", "access"]) {
    await run(`location.hash = "${view}"`);
    await until(view === "search" ? READY.search : `$("people").children.length === 2`, `${view} of an auditor`);
    if (await run(`/acme|berlin|lagos|initech/.test(document.body.innerText)`)) problems.push(`${view} shows an auditor another tenant`);
  }
  await equal(`$("add").checkVisibility()`, false);
  // Chrome reports the refused requests that follow as errors.
  await send("Log.disable");
  use(operator);
  await click("#people .person:nth-child(2) button");
  await until(`!$("people").textContent.includes("sam")`, "taking access away");
  use(sam);
  await run(`load()`);
  await until(`$("chain").textContent.includes("Signed out") && $("chain").querySelector("a")`, "signing out who was removed");

  // Somebody comes in through the identity provider, with the tenants of their groups.
  const account = await open(new URL("/", address).href, true, ["Runtime"]);
  await until(GATE, "the page to sign in on");
  await look("fleet-sign-in");
  await click("a.act");
  await until(`typeof fleet === "object" && fleet && me.name.startsWith("lee-") && me.role === "auditor"`, "signing in at the provider");
  await until(`document.querySelectorAll(".gateway").length === 3`, "the tenant of a group");
  await run(`location.hash = "access"`);
  await until(`$("people").textContent.includes("auditor, by group")`, "where the role comes from");
  if (await run(`/acme|berlin|lagos|initech/.test(document.body.innerText)`)) problems.push("an account sees another tenant");
  await look("fleet-account");
  use(operator);
  await run(`showPeople()`);
  await until(`$("people").querySelector(".person:nth-child(2) button")?.textContent === "Sign out"`, "showing the account to the operator");
  await equal(`Boolean($("people").querySelector(".person:nth-child(2) select"))`, false);
  await look("fleet-people");
  use(account);
  await click("#sign-out");
  await until(GATE, "signing out");
});
