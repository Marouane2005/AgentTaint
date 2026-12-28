// Opens the dashboard in Chrome and looks for what a person would stumble over:
//   node page.mjs CHROME URL [FOLDER FOR SCREENSHOTS]
// Prints one line for each problem and fails if there is any.
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const [, , chrome, address, folder] = process.argv;
const SIZES = [["mobile", 390, 844], ["desktop", 1440, 900]];
const profile = mkdtempSync(join(tmpdir(), "agenttaint-page-"));
const browser = spawn(chrome, ["--headless=new", "--no-sandbox", "--disable-gpu", "--hide-scrollbars", "--remote-debugging-port=0", `--user-data-dir=${profile}`, "about:blank"], { stdio: ["ignore", "ignore", "pipe"] });
const problems = [];
const wait = (ms) => new Promise((done) => setTimeout(done, ms));

const endpoint = await new Promise((found, failed) => {
  let text = "";
  browser.stderr.on("data", (more) => {
    text += more;
    const at = /DevTools listening on (\S+)/.exec(text);
    if (at) found(at[1]);
  });
  browser.on("exit", () => failed(new Error(`Chrome ended: ${text}`)));
});
const socket = new WebSocket(endpoint);
await new Promise((done) => socket.addEventListener("open", done, { once: true }));
const waiting = new Map();
let next = 1;
let session;
socket.addEventListener("message", ({ data }) => {
  const message = JSON.parse(data);
  waiting.get(message.id)?.(message);
  if (message.method === "Runtime.exceptionThrown") problems.push(`script error: ${message.params.exceptionDetails.exception?.description}`);
  if (message.method === "Log.entryAdded" && message.params.entry.level === "error") problems.push(`browser: ${message.params.entry.text} ${message.params.entry.url ?? ""}`);
});
async function send(method, params = {}, to = session) {
  const id = next++;
  socket.send(JSON.stringify({ id, method, params, sessionId: to ?? undefined }));
  const { result, error } = await new Promise((done) => waiting.set(id, done));
  if (error) throw new Error(`${method}: ${error.message}`);
  return result;
}
async function run(expression) {
  const { result, exceptionDetails } = await send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
  if (exceptionDetails) throw new Error(exceptionDetails.exception?.description ?? expression);
  return result.value;
}
async function until(condition, what) {
  for (let i = 0; i < 150; i++) {
    if (await run(condition)) return true;
    await wait(100);
  }
  problems.push(`${what} did not happen; ${condition}`);
  return false;
}
async function type(id, text) {
  await run(`$("${id}").focus(); $("${id}").select()`);
  await send("Input.insertText", { text });
}
async function press(key) {
  for (const type of ["keyDown", "keyUp"]) await send("Input.dispatchKeyEvent", { type, key, code: key });
}
const click = (selector) => run(`document.querySelector(${JSON.stringify(selector)}).click()`);

// Runs in the page.
function inspect() {
  const found = [];
  const name = (node) => `${node.tagName.toLowerCase()}${node.id ? `#${node.id}` : ""}.${[...node.classList].join(".")} "${node.textContent.trim().slice(0, 30)}"`;
  const scrolls = (node) => {
    for (let at = node.parentElement; at; at = at.parentElement) if (getComputedStyle(at).overflowX !== "visible") return true;
    return false;
  };
  if (document.documentElement.scrollWidth > innerWidth) found.push(`the page is ${document.documentElement.scrollWidth} wide`);
  const shown = [...document.body.querySelectorAll("*")].filter((node) => node.checkVisibility() && !node.closest("svg"));
  const boxes = new Map(shown.map((node) => [node, node.getBoundingClientRect()]));
  for (const [node, box] of boxes) {
    if (!box.width || node.matches(".marker")) continue;
    if ((box.right > innerWidth + 1 || box.left < -1) && !scrolls(node)) found.push(`sticks out: ${name(node)}`);
    if (getComputedStyle(node).overflowX === "visible" && node.scrollWidth > node.clientWidth + 1 && node.clientWidth && getComputedStyle(node).display !== "inline" && !scrolls(node)) found.push(`content is wider than its box: ${name(node)}`);
  }
  const controls = shown.filter((node) => node.matches("button, select, input, textarea, summary"));
  for (const [index, a] of controls.entries()) {
    const box = boxes.get(a);
    if (box.height < 24 || box.width < 24) found.push(`too small to press: ${name(a)}`);
    if (!(a.ariaLabel || a.labels?.length || a.textContent.trim())) found.push(`has no name: ${name(a)}`);
    for (const b of controls.slice(index + 1)) {
      const other = boxes.get(b);
      const x = Math.min(box.right, other.right) - Math.max(box.left, other.left);
      const y = Math.min(box.bottom, other.bottom) - Math.max(box.top, other.top);
      if (x > 2 && y > 2 && !a.contains(b) && !b.contains(a) && !a.closest(".bar") && !b.closest(".bar") && !scrolls(a) && !scrolls(b)) found.push(`overlap: ${name(a)} and ${name(b)}`);
    }
  }
  // Text has to stand out from what is behind it (WCAG AA).
  const canvas = document.createElement("canvas").getContext("2d", { willReadFrequently: true });
  const rgb = (color) => { canvas.clearRect(0, 0, 1, 1); canvas.fillStyle = color; canvas.fillRect(0, 0, 1, 1); return canvas.getImageData(0, 0, 1, 1).data; };
  const light = (c) => [0.2126, 0.7152, 0.0722].reduce((sum, w, i) => sum + w * (c[i] / 255 <= 0.04045 ? c[i] / 255 / 12.92 : ((c[i] / 255 + 0.055) / 1.055) ** 2.4), 0);
  for (const node of shown) {
    if (![...node.childNodes].some((child) => child.nodeType === 3 && child.data.trim()) || node.closest(":disabled, .answered, .off")) continue;
    let back = node;
    while (back.parentElement && rgb(getComputedStyle(back).backgroundColor)[3] < 255) back = back.parentElement;
    const [a, b] = [light(rgb(getComputedStyle(node).color)), light(rgb(getComputedStyle(back).backgroundColor))];
    const contrast = (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
    if (contrast < 4.5) found.push(`contrast ${contrast.toFixed(1)}: ${name(node)}`);
  }
  return [...new Set(found)];
}

async function look(what) {
  for (const [name, width, height] of SIZES) {
    await send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: name === "mobile" });
    await wait(100);
    for (const problem of await run(`(${inspect})()`)) problems.push(`${what}, ${name}: ${problem}`);
    if (!folder) continue;
    const { data } = await send("Page.captureScreenshot", { captureBeyondViewport: true });
    writeFileSync(join(folder, `${what}-${name}.png`), Buffer.from(data, "base64"));
  }
}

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

try {
  const { targetId } = await send("Target.createTarget", { url: "about:blank" });
  ({ sessionId: session } = await send("Target.attachToTarget", { targetId, flatten: true }));
  for (const domain of ["Page", "Runtime", "Log"]) await send(`${domain}.enable`);
  await send("Page.navigate", { url: address });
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
  const operator = session;
  const { browserContextId } = await send("Target.createBrowserContext", {}, null);
  const { targetId: other } = await send("Target.createTarget", { url: link, browserContextId }, null);
  ({ sessionId: session } = await send("Target.attachToTarget", { targetId: other, flatten: true }, null));
  for (const domain of ["Runtime", "Log"]) await send(`${domain}.enable`);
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
  const auditor = session;
  // Chrome reports the refused requests that follow as errors.
  await send("Log.disable");
  session = operator;
  await click("#people .person:nth-child(2) button");
  await until(`!$("people").textContent.includes("sam")`, "removing somebody");
  session = auditor;
  await until(`$("chain").textContent.includes("Signed out")`, "signing out who was removed");

  // Somebody comes in through the identity provider, which is another site.
  const { browserContextId: fresh } = await send("Target.createBrowserContext", {}, null);
  const { targetId: third } = await send("Target.createTarget", { url: new URL("/", address).href, browserContextId: fresh }, null);
  ({ sessionId: session } = await send("Target.attachToTarget", { targetId: third, flatten: true }, null));
  await send("Runtime.enable");
  const gate = `document.readyState === "complete" && document.querySelector("a[href='/sso/start']")?.checkVisibility()`;
  await until(gate, "the page to sign in on");
  await look("sign-in");
  await click("a.act");
  await until(`typeof me === "object" && me.name.startsWith("lee-") && me.role === "approver"`, "signing in at the provider");
  if (await run(`location.pathname + location.search + document.cookie`) !== "/") problems.push("something of the sign-in is left in the page");
  await run(`location.hash = "people"`);
  await until(READY.people, "the people for an account");
  if (!(await run(`$("people").textContent.includes("approver, by group")`))) problems.push("nothing says where the role comes from");
  await look("account");
  const account = session;
  session = operator;
  await until(`$("people").textContent.includes("lee-")`, "showing the account to the operator");
  if (await run(`$("people").querySelector(".person:nth-child(2) select")`)) problems.push("the role of an account can be chosen here");
  if (await run(`$("people").querySelector(".person:nth-child(2) button").textContent`) !== "Sign out") problems.push("an account cannot be signed out");
  session = account;
  await click("#sign-out");
  await until(gate, "signing out");
  session = operator;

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
} catch (error) {
  problems.push(String(error.stack));
} finally {
  browser.removeAllListeners("exit");
  await new Promise((done) => { browser.on("exit", done); browser.kill(); });
  rmSync(profile, { recursive: true, force: true, maxRetries: 5 });
}
for (const problem of new Set(problems)) console.log(problem);
process.exit(problems.length ? 1 : 0);
