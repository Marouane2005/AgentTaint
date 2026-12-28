// Opens the dashboard in Chrome and looks for what a person would stumble over:
//   node page.mjs CHROME URL [FOLDER FOR SCREENSHOTS]
// Prints one line for each problem and fails if there is any.
import { address, check, click, folder, GATE, inspect, look, open, press, problems, run, send, SIZES, type, until, use, wait } from "./browser.mjs";
import { writeFileSync } from "node:fs";
import { join } from "node:path";

const READY = {
  activity: `$("stream").children.length > 5`,
  approvals: `$("inbox").children.length > 0`,
  sessions: `$("arguments").children.length > 0 && $("edges").children.length > 0`,
  agents: `$("team").children.length > 0`,
  replay: `$("known").children.length > 0`,
  policy: `$("source").value.length > 0`,
  people: `$("people").children.length > 0 && $("roles").children.length > 0`,
  sandbox: `$("rules").children.length > 0 && $("runs").children.length > 0`,
};

await check(async () => {
  const operator = await open(address);
  await until(`typeof events === "object" && events.length > 5 && document.readyState === "complete"`, "loading");

  const views = await run(`tabs.map((tab) => tab.id.slice(4))`);
  for (const view of views) if (!READY[view]) problems.push(`${view} is not looked at`);
  for (const [name, width, height] of SIZES) {
    await send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: name === "mobile" });
    for (const theme of ["light", "dark"]) {
      await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: theme }, { name: "prefers-reduced-motion", value: "reduce" }] });
      for (const view of views) {
        await run(`location.hash = "${view}"`);
        if (!(await until(READY[view] ?? "true", `${view} at ${name}`))) continue;
        if (view === "activity") await run(`$("stream").querySelectorAll("details").forEach((row, i) => { row.open = i % 4 === 0; })`);
        if (view === "sandbox") await run(`document.querySelectorAll("#runs details, #rules details").forEach((row) => { row.open = true; })`);
        if (view === "replay") await run(`$("other").selectedIndex = 1; $("other").dispatchEvent(new Event("change"))`);
        await wait(100);
        for (const problem of await run(`(${inspect})()`)) problems.push(`${view}, ${name}, ${theme}: ${problem}`);
        if (folder) {
          const { data } = await send("Page.captureScreenshot", { captureBeyondViewport: true });
          writeFileSync(join(folder, `${view}-${name}-${theme}.png`), Buffer.from(data, "base64"));
        }
      }
    }
  }
  if (await run(`getComputedStyle(document.querySelector(".act")).transitionDuration`) !== "0s") problems.push("moves although reduced motion is asked for");

  // The tabs with the keyboard alone.
  await run(`location.hash = "activity"; $("tab-activity").focus()`);
  for (const view of views.slice(1)) {
    await press("ArrowRight");
    if (!(await run(`visible("${view}") && document.activeElement.id === "tab-${view}"`))) problems.push(`the arrow keys do not lead to ${view}`);
  }

  // Replay: every event can be reached, and every decision made again.
  await run(`location.hash = "replay"`);
  await until(READY.replay, "the replay");
  await click(`[data-step="first"]`);
  await until(`$("position").value === "0" && $("place").textContent.startsWith("1 of")`, "going to the first event");
  await click(`[data-step="1"]`);
  await until(`$("place").textContent.startsWith("2 of")`, "going one further");
  await click("#check-all");
  await until(`$("check-status").textContent.includes("came out the same")`, "the replay of everything");

  // Policy: a mistake is shown with its place, a change simulated, then saved.
  await run(`location.hash = "policy"`);
  await until(READY.policy, "the policy");
  const before = await run(`$("source").value`);
  await type("source", `${before}\nblock x when nonsense;`);
  await until(`$("findings-status").textContent === "Does not compile" && $("findings").children.length > 0 && $("save").disabled`, "finding a mistake");
  await click("#findings button");
  if (await run(`$("source").value[$("source").selectionStart]`) !== "n") problems.push("a finding does not lead to its place");
  await type("source", `${before}\nblock no-mail when operation is mcp_tool;`);
  await until(`$("findings-status").textContent === "Valid, not saved" && !$("save").disabled`, "a valid draft");
  await click("#simulate");
  await until(`Number($("changes").querySelector(".figure b")?.textContent) > 0`, "a simulation with changes");
  await look("simulation");
  await click("#save");
  await until(`$("findings-status").textContent.startsWith("Saved")`, "saving");
  await click("#changes .changes button");
  await until(`visible("replay") && $("known").children.length > 1`, "opening a changed decision");

  // Somebody gets a role and a link, and sees only what the role allows.
  await run(`location.hash = "people"`);
  await until(READY.people, "the people");
  await type("name", "sam");
  await run(`$("role").value = "auditor"`);
  await click("#add button");
  await until(`!$("invitation").hidden && $("people").textContent.includes("sam")`, "adding somebody");
  await look("invitation");
  const link = await run(`$("link").value`);
  const auditor = await open(link, true);
  await until(`typeof me === "object" && me.name === "sam" && me.role === "auditor"`, "signing in as an auditor");
  await run(`location.hash = "approvals"`);
  await until(READY.approvals, "the approvals of an auditor");
  if (await run(`$("inbox").querySelectorAll("button").length`)) problems.push("an auditor is offered to approve");
  for (const [view, id] of [["agents", "stop"], ["policy", "save"], ["policy", "simulate"], ["people", "add"]]) {
    await run(`location.hash = "${view}"`);
    await until(READY[view], `${view} for an auditor`);
    if (await run(`$("${id}").checkVisibility()`)) problems.push(`an auditor is offered to ${id}`);
  }
  await run(`location.hash = "replay"`);
  await until(READY.replay, "the replay of an auditor");
  // Chrome reports the refused requests that follow as errors.
  await send("Log.disable");
  use(operator);
  await click("#people .person:nth-child(2) button");
  await until(`!$("people").textContent.includes("sam")`, "removing somebody");
  use(auditor);
  await until(`$("chain").textContent.includes("Signed out")`, "signing out who was removed");

  // Somebody comes in through the identity provider, which is another site.
  const account = await open(new URL("/", address).href, true, ["Runtime"]);
  await until(GATE, "the page to sign in on");
  await look("sign-in");
  await click("a.act");
  await until(`typeof me === "object" && me.name.startsWith("lee-") && me.role === "approver"`, "signing in at the provider");
  if (await run(`location.pathname + location.search + document.cookie`) !== "/") problems.push("something of the sign-in is left in the page");
  await run(`location.hash = "people"`);
  await until(READY.people, "the people for an account");
  if (!(await run(`$("people").textContent.includes("approver, by group")`))) problems.push("nothing says where the role comes from");
  await look("account");
  use(operator);
  await until(`$("people").textContent.includes("lee-")`, "showing the account to the operator");
  if (await run(`$("people").querySelector(".person:nth-child(2) select")`)) problems.push("the role of an account can be chosen here");
  if (await run(`$("people").querySelector(".person:nth-child(2) button").textContent`) !== "Sign out") problems.push("an account cannot be signed out");
  use(account);
  await click("#sign-out");
  await until(GATE, "signing out");
  use(operator);

  // Asking for several replays at once is no error.
  await run(`location.hash = "replay"`);
  await until(READY.replay, "the replay");
  await run(`Promise.all([0, 1, 2].map((sequence) => inTurn(() => call("/api/moment", { sequence }))))`);

  // Stopping a session takes two steps.
  await run(`location.hash = "agents"`);
  await until(READY.agents, "the agents");
  await click("#stop");
  await until(`$("stop").textContent === "Stop for good"`, "asking before the session is stopped");
  await click("#stop");
  await until(`$("stop-status").textContent.startsWith("This session was stopped") && $("stop").hidden`, "stopping the session");
});
