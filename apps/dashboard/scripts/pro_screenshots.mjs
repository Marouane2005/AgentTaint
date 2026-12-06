// Screenshots of the AgentTaint Pro pages at phone and desktop widths, plus an
// overflow check at 390px. Serve the static build first:
//   AGENTTAINT_DEMO_MODE=1 AGENTTAINT_UI_DIR=apps/dashboard/out PORT=8099 python -m agenttaint_api
//   SITE_URL=http://127.0.0.1:8099 node scripts/pro_screenshots.mjs <outDir>
// CHROME_PATH overrides the browser binary (defaults to Playwright's own, else system chrome).
import { existsSync, mkdirSync } from "node:fs";
import path from "node:path";
import { chromium } from "playwright";

const base = (process.env.SITE_URL || "http://127.0.0.1:8099").replace(/\/$/, "");
const outDir = path.resolve(process.argv[2] || "pro-shots");
mkdirSync(outDir, { recursive: true });

const SYSTEM_CHROME = "/usr/bin/google-chrome";
const executablePath =
  process.env.CHROME_PATH ||
  (existsSync(chromium.executablePath()) ? undefined : existsSync(SYSTEM_CHROME) ? SYSTEM_CHROME : undefined);
const browser = await chromium.launch({ executablePath });

const SIZES = [
  { tag: "390", width: 390, height: 844 },
  { tag: "1280", width: 1280, height: 900 },
];
// Fake key for the success page only. It is not a real license.
const FAKE_KEY = `ATP1.${"eyJsaWQiOiJsaWNfZGVtbyIsInBsYW4iOiJwcm8ifQ".repeat(3)}.${"c2lnbmF0dXJlLWV4YW1wbGU".repeat(4)}`;
const TXN = "txn_01hxyz1234567890";
const overflow = [];

async function settle(page, quick) {
  if (!quick) await page.waitForLoadState("networkidle");
  await page.waitForTimeout(500);
}

// `quick` skips the network-idle wait for pages that hold a request open on purpose.
async function snap(page, size, name, quick = false) {
  await settle(page, quick);
  const wide = await page.evaluate(() => {
    const el = document.documentElement;
    const bad = [...document.querySelectorAll("body *")]
      .filter((n) => n.getBoundingClientRect().right > el.clientWidth + 1 && !n.closest(".table-wrap, pre, .diff-view, .code"))
      .slice(0, 3)
      .map((n) => `${n.tagName.toLowerCase()}.${String(n.className).split(" ")[0]}`);
    return { overflowing: el.scrollWidth > el.clientWidth + 1, bad };
  });
  if (size.width === 390 && (wide.overflowing || wide.bad.length)) overflow.push(`${name}: ${JSON.stringify(wide)}`);
  await page.screenshot({ path: path.join(outDir, `${name}-${size.tag}.png`), fullPage: true });
  console.log(`saved ${name}-${size.tag}.png`);
}

for (const size of SIZES) {
  const context = await browser.newContext({ viewport: { width: size.width, height: size.height }, colorScheme: "dark" });
  const page = await context.newPage();
  const go = (p) => page.goto(`${base}${p}`, { waitUntil: "networkidle", timeout: 60000 });

  await go("/pricing/");
  await page.waitForSelector(".price-table");
  await snap(page, size, "pricing");

  // Success page states. The claim route is mocked: this is a demo server without billing.
  await page.route("**/api/v1/billing/license/claim**", async (route) => {
    await new Promise((r) => setTimeout(r, 60000));
    await route.abort();
  });
  await page.goto(`${base}/pricing/success/?_ptxn=${TXN}`, { waitUntil: "load" });
  await page.waitForSelector(".claim-wait");
  await snap(page, size, "success-loading", true);
  await page.unroute("**/api/v1/billing/license/claim**");

  await go("/pricing/success/");
  await page.waitForSelector(".claim-warn");
  await snap(page, size, "success-no-id");

  await page.route("**/api/v1/billing/license/claim**", (route) =>
    route.fulfill({ status: 503, contentType: "application/json", body: '{"detail":"billing is not enabled"}' }),
  );
  await go(`/pricing/success/?_ptxn=${TXN}`);
  await page.waitForSelector(".claim-bad", { timeout: 30000 });
  await snap(page, size, "success-error");
  await page.unroute("**/api/v1/billing/license/claim**");

  await page.route("**/api/v1/billing/license/claim**", (route) =>
    route.fulfill({ status: 404, contentType: "application/json", body: '{"detail":"none"}' }),
  );
  await page.clock.install();
  await page.goto(`${base}/pricing/success/?_ptxn=${TXN}`, { waitUntil: "load" });
  await page.waitForSelector(".claim-wait");
  for (let i = 0; i < 12; i++) await page.clock.runFor(10000);
  await page.waitForSelector(".claim-warn h2");
  await snap(page, size, "success-pending");
  await page.unroute("**/api/v1/billing/license/claim**");

  const ok = new Date(Date.now() + 40 * 86400000).toISOString();
  await page.route("**/api/v1/billing/license/claim**", (route) =>
    route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ key: FAKE_KEY, lid: "lic_demo", expires_at: ok }) }),
  );
  await go(`/pricing/success/?_ptxn=${TXN}`);
  await page.waitForSelector(".claim-ok");
  await snap(page, size, "success-key");
  await page.unroute("**/api/v1/billing/license/claim**");

  await go("/history/");
  await page.waitForSelector(".data-table");
  await snap(page, size, "history");
  await page.locator(".data-table tbody tr").first().click();
  await page.waitForSelector(".audit-detail dl");
  await snap(page, size, "history-detail");

  await go("/policies/");
  await page.waitForSelector(".version-list");
  await page.getByRole("button", { name: "View diff" }).first().click();
  await page.getByRole("button", { name: "Roll back to this" }).first().isDisabled();
  await snap(page, size, "policies");

  await go("/reports/");
  await page.waitForSelector(".report-summary");
  await snap(page, size, "reports");
  await page.getByRole("button", { name: "Month" }).click();
  await page.waitForTimeout(600);
  await snap(page, size, "reports-month");

  await go("/license/");
  await page.waitForSelector(".license-status");
  await snap(page, size, "license");

  // Locked state: what a self-hosted server without a key answers.
  for (const [route, api] of [["history", "history"], ["policies", "policies"], ["reports", "reports"]]) {
    await page.route(`**/api/v1/pro/${api}**`, (r) =>
      r.fulfill({ status: 402, contentType: "application/json", body: JSON.stringify({ error: "pro_required", feature: api }) }),
    );
    await go(`/${route}/`);
    await page.waitForSelector(".pro-locked");
    await snap(page, size, `locked-${route}`);
    await page.unroute(`**/api/v1/pro/${api}**`);
  }
  await page.route("**/api/v1/license", (r) =>
    r.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ active: true, plan: "pro", features: ["history", "policies", "reports", "support"], expires_at: new Date(Date.now() + 33 * 86400000).toISOString(), days_left: 33, reason: null }) }),
  );
  await go("/license/");
  await page.waitForSelector(".license-status");
  await snap(page, size, "license-active");

  await go("/product/");
  await page.locator("#pricing").scrollIntoViewIfNeeded();
  await page.locator("#pricing").screenshot({ path: path.join(outDir, `product-pricing-${size.tag}.png`) });
  console.log(`saved product-pricing-${size.tag}.png`);
  await context.close();
}
await browser.close();
if (overflow.length) {
  console.log("OVERFLOW at 390px:\n" + overflow.join("\n"));
  process.exitCode = 1;
} else console.log("no horizontal overflow at 390px");
