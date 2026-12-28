// Drives Chrome for the tests of the pages, and looks for what a person would
// stumble over. The arguments are CHROME URL [FOLDER FOR SCREENSHOTS].
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export const [, , chrome, address, folder] = process.argv;
export const SIZES = [["mobile", 390, 844], ["desktop", 1440, 900]];
const profile = mkdtempSync(join(tmpdir(), "agenttaint-page-"));
const browser = spawn(chrome, ["--headless=new", "--no-sandbox", "--disable-gpu", "--hide-scrollbars", "--remote-debugging-port=0", `--user-data-dir=${profile}`, "about:blank"], { stdio: ["ignore", "ignore", "pipe"] });
export const problems = [];
export const wait = (ms) => new Promise((done) => setTimeout(done, ms));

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
export async function send(method, params = {}, to = session) {
  const id = next++;
  socket.send(JSON.stringify({ id, method, params, sessionId: to ?? undefined }));
  const { result, error } = await new Promise((done) => waiting.set(id, done));
  if (error) throw new Error(`${method}: ${error.message}`);
  return result;
}
export async function run(expression) {
  const { result, exceptionDetails } = await send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
  if (exceptionDetails) throw new Error(exceptionDetails.exception?.description ?? expression);
  return result.value;
}
export async function until(condition, what) {
  for (let i = 0; i < 150; i++) {
    if (await run(condition)) return true;
    await wait(100);
  }
  problems.push(`${what} did not happen; ${condition}`);
  return false;
}
export async function type(id, text) {
  await run(`$("${id}").focus(); $("${id}").select()`);
  await send("Input.insertText", { text });
}
export async function press(key) {
  for (const type of ["keyDown", "keyUp"]) await send("Input.dispatchKeyEvent", { type, key, code: key });
}
export const click = (selector) => run(`document.querySelector(${JSON.stringify(selector)}).click()`);

// Runs in the page.
export function inspect() {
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
    // A box to tick is pressed by its label.
    const box = boxes.get(a.type === "checkbox" ? a.labels[0] : a);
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

export async function look(what) {
  for (const [name, width, height] of SIZES) {
    await send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: name === "mobile" });
    await wait(100);
    for (const problem of await run(`(${inspect})()`)) problems.push(`${what}, ${name}: ${problem}`);
    if (!folder) continue;
    const { data } = await send("Page.captureScreenshot", { captureBeyondViewport: true });
    writeFileSync(join(folder, `${what}-${name}.png`), Buffer.from(data, "base64"));
  }
}

/** Whether the page to sign in on at the identity provider is there. */
export const GATE = `document.readyState === "complete" && document.querySelector("a[href='/sso/start']")?.checkVisibility()`;

/** Opens a page, in the profile of somebody else if `isOther`. Without the
 * domain `Log`, a page that is refused is no problem. */
export async function open(url, isOther = false, domains = ["Page", "Runtime", "Log"]) {
  const more = isOther ? await send("Target.createBrowserContext", {}, null) : {};
  const { targetId } = await send("Target.createTarget", { url: "about:blank", ...more }, null);
  ({ sessionId: session } = await send("Target.attachToTarget", { targetId, flatten: true }, null));
  for (const domain of domains) await send(`${domain}.enable`);
  await send("Page.navigate", { url });
  return session;
}

/** Goes on in a page that `open` returned. */
export function use(page) {
  session = page;
}

/** Runs the test, prints what it found and ends. */
export async function check(test) {
  try {
    await test();
  } catch (error) {
    problems.push(String(error.stack));
  } finally {
    browser.removeAllListeners("exit");
    await new Promise((done) => { browser.on("exit", done); browser.kill(); });
    rmSync(profile, { recursive: true, force: true, maxRetries: 5 });
  }
  for (const problem of new Set(problems)) console.log(problem);
  process.exit(problems.length ? 1 : 0);
}
