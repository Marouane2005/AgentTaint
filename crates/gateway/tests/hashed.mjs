// Opens the dashboard of a gateway whose log has only hashes, in Chrome:
//   node hashed.mjs CHROME URL [FOLDER FOR SCREENSHOTS]
// Prints one line for each problem and fails if there is any.
import { address, check, click, folder, inspect, open, problems, run, send, SIZES, until, wait } from "./browser.mjs";
import { writeFileSync } from "node:fs";
import { join } from "node:path";

await check(async () => {
  await open(address);
  await until(`typeof events === "object" && events.length > 1 && document.readyState === "complete"`, "loading");
  for (const [name, width, height] of SIZES) {
    await send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: name === "mobile" });
    for (const theme of ["light", "dark"]) {
      await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: theme }, { name: "prefers-reduced-motion", value: "reduce" }] });
      for (const view of ["activity", "approvals"]) {
        await run(`location.hash = "${view}"`);
        await until(`visible("${view}")`, view);
        await run(`$("stream").querySelectorAll("details").forEach((row) => { row.open = true; })`);
        await until(`$("${view === "activity" ? "stream" : "inbox"}").textContent.includes("only keyed hashes")`, `saying what is missing, in ${view}`);
        await wait(100);
        for (const problem of await run(`(${inspect})()`)) problems.push(`${view}, ${name}, ${theme}: ${problem}`);
        if (/NaN|undefined|\[object/.test(await run(`document.body.innerText`))) problems.push(`${view} shows something that is not there`);
        if (!folder) continue;
        const { data } = await send("Page.captureScreenshot", { captureBeyondViewport: true });
        writeFileSync(join(folder, `hashed-${view}-${name}-${theme}.png`), Buffer.from(data, "base64"));
      }
    }
  }
  if (await run(`[...$("inbox").querySelectorAll("button")].map((b) => b.textContent).join()`) !== "Deny") problems.push("something else than denying is offered");
  await click("#inbox button");
  await until(`$("inbox").textContent.includes("Denied.")`, "denying");
});
