"use strict";
/** Local-only functionality checks. No Cloudflare bypass, external navigation, or inquiry submission. */
const assert = require("node:assert/strict");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const {HEADER, policy, observe, violations} = require("./csp_policy.cjs");

const MIME = {".html":"text/html; charset=utf-8",".css":"text/css",".js":"application/javascript",
  ".svg":"image/svg+xml",".png":"image/png",".jpg":"image/jpeg",".jpeg":"image/jpeg",
  ".webp":"image/webp",".ico":"image/x-icon",".webmanifest":"application/manifest+json",
  ".woff":"font/woff",".woff2":"font/woff2",".avif":"image/avif",".gif":"image/gif"};

async function serve(root, candidate = null, enforce = false) {
  root = fs.realpathSync(root);
  const server = http.createServer((req, res) => {
    try {
      let relative = decodeURIComponent(new URL(req.url, "http://localhost").pathname).replace(/^\/+/, "") || "index.html";
      if (relative.endsWith("/")) relative += "index.html";
      if (!["GET", "HEAD"].includes(req.method) || relative.split("/").some(p => p.startsWith("."))) {
        res.writeHead(403).end(); return;
      }
      const file = fs.realpathSync(path.resolve(root, relative));
      const type = MIME[path.extname(file).toLowerCase()];
      if (!file.startsWith(root + path.sep) || !type || !fs.statSync(file).isFile()) {
        res.writeHead(404).end(); return;
      }
      const headers = {"Content-Type":type, "Cache-Control":"no-store"};
      if (candidate && type.startsWith("text/html")) headers[enforce ? "Content-Security-Policy" : HEADER] = candidate;
      res.writeHead(200, headers);
      if (req.method === "HEAD") res.end(); else fs.createReadStream(file).pipe(res);
    } catch { res.writeHead(404).end(); }
  });
  await new Promise((resolve, reject) => {server.once("error", reject); server.listen(0, "127.0.0.1", resolve);});
  return {origin: "http://127.0.0.1:" + server.address().port, close: () => new Promise(resolve => server.close(resolve))};
}

async function common(page, origin, mode) {
  const response = await page.goto(origin + "/", {waitUntil:"load", timeout:15000});
  assert.equal(response.status(), 200);
  assert.equal(await page.locator("main").count(), 1);
  assert.equal(await page.locator("h1").count(), 1);
  assert.equal(await page.locator("[style], [onclick], [onerror], script:not([src])").count(), 0);
  await page.keyboard.press("Tab");
  assert.equal(await page.locator("a.skip-link").evaluate(el => document.activeElement === el), true);
  await page.keyboard.press("Enter");
  assert.equal(await page.locator("main").evaluate(el => document.activeElement === el), true);
  await page.evaluate(async () => { await document.fonts.ready; });
  const width = mode === "mobile" ? 390 : 1440;
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth) <= width + 4, "No horizontal overflow");
  // Force lazy images to load in the isolated browser, not on a public site.
  const broken = await page.evaluate(async () => {
    await Promise.all([...document.images].map(img => { img.loading = "eager"; return img.decode().catch(() => {}); }));
    return [...document.images].filter(img => !img.complete || !img.naturalWidth).map(img => img.getAttribute("src"));
  });
  assert.deepEqual(broken, []);
}

async function enterprises(page) {
  assert.match(await page.title(), /Blackthorn Enterprises/);
  for (const fragment of ["work","brands","mission","contact"]) {
    await page.locator('nav a[href="#' + fragment + '"]').click();
    assert.equal(new URL(page.url()).hash, "#" + fragment);
    assert.equal(await page.locator("#" + fragment).count(), 1);
  }
  assert.ok(await page.locator(".brand-card").count() >= 3);
  assert.equal(await page.locator("#year").innerText(), String(new Date().getFullYear()));
}

async function tropicals(page, mode, priorViolations) {
  assert.match(await page.title(), /Tropical Plants/);
  if (mode === "mobile") {
    await page.locator(".nav-toggle").click();
    assert.equal(await page.locator(".nav-toggle").getAttribute("aria-expanded"), "true");
    await page.locator('#site-nav a[href="#shop"]').click();
    assert.equal(await page.locator(".nav-toggle").getAttribute("aria-expanded"), "false");
  }
  const card = page.locator(".plant-card[data-sku='queen-node']");
  const button = card.locator("[data-add-to-cart]");
  const total = page.locator("[data-cart-total]");
  const count = page.locator("[data-cart-count]");
  const expected = new Intl.NumberFormat("en-US", {style:"currency",currency:"USD",maximumFractionDigits:0}).format(Number(await card.getAttribute("data-price")));
  assert.equal(await count.innerText(), "0");
  await page.locator('[data-filter="node"]').click();
  assert.ok(await card.isVisible());
  assert.equal(await page.locator('.plant-card:visible:not([data-stage="node"])').count(), 0);
  await page.locator('[data-filter="all"]').click();
  await button.click();
  assert.equal(await count.innerText(), "1");
  assert.equal(await total.innerText(), expected);
  assert.equal(await page.locator("[data-cart-panel]").getAttribute("aria-hidden"), "false");
  await page.waitForFunction(() => document.activeElement?.matches("[data-cart-close]"), null, {timeout:3000});
  await page.keyboard.press("Escape");
  assert.equal(await page.locator("[data-cart-panel]").getAttribute("aria-hidden"), "true");
  assert.equal(await button.evaluate(el => document.activeElement === el), true);
  priorViolations.push(...await violations(page));
  await page.reload({waitUntil:"load"});
  assert.equal(await count.innerText(), "1");
  await page.locator("[data-cart-open]").click();
  await page.locator("[data-remove-item='queen-node']").click();
  assert.equal(await count.innerText(), "0");
  assert.equal(await total.innerText(), "$0");
  await page.keyboard.press("Escape");
}

async function main() {
  const sites = [["Enterprises", process.argv[2], enterprises, "enterprises"], ["Tropicals", process.argv[3], tropicals, "tropicals"]];
  const {chromium} = require("playwright");
  const browser = await chromium.launch({headless:true});
  const results = [];
  try {
    for (const [site, root, checks, slug] of sites) {
      const server = await serve(root, policy(slug), true);
      try {
        for (const mode of ["desktop","mobile"]) {
          const context = await browser.newContext({viewport:mode === "mobile" ? {width:390,height:844} : {width:1440,height:900},
            isMobile:mode === "mobile", hasTouch:mode === "mobile", reducedMotion:"reduce", serviceWorkers:"block"});
          // Every network request must remain on the ephemeral loopback origin.
          await context.route("**/*", route => {
            const request = route.request();
            return new URL(request.url()).origin === server.origin && ["GET","HEAD"].includes(request.method()) ?
              route.continue() : route.abort();
          });
          await observe(context);
          const page = await context.newPage();
          page.setDefaultTimeout(8000);
          const errors = [], badResources = [];
          page.on("pageerror", error => errors.push(String(error)));
          page.on("response", response => { if (response.status() >= 400 && new URL(response.url()).origin === server.origin) badResources.push(response.url()); });
          try {
            await common(page, server.origin, mode);
            const priorViolations = [];
            await checks(page, mode, priorViolations);
            assert.deepEqual(errors, []);
            assert.deepEqual(badResources, []);
            const cspViolations = [...priorViolations, ...await violations(page)];
            assert.deepEqual(cspViolations, [], "Strict localhost CSP violations");
            results.push({site,mode,status:"LOCAL_PASS",cspViolations,cspClassification:cspViolations.length ? "CSP_REPORT_REVIEW" : "LOCAL_NO_OBSERVED_VIOLATIONS",edgeCompatibility:"NOT_TESTED_LOCAL_SOURCE"});
          } catch (error) { results.push({site,mode,status:"LOCAL_APPLICATION_FAILURE",detail:String(error).slice(0,500)}); }
          finally { await context.close(); }
        }
      } finally { await server.close(); }
    }
  } finally { await browser.close(); }
  const rows = ["## Local browser regression (not production or Cloudflare)", "", "| Site | Viewport | Result |", "| --- | --- | --- |"];
  for (const r of results) { console.log("LOCAL_RESULT", JSON.stringify(r)); rows.push("| " + r.site + " | " + r.mode + " | " + r.status + " |"); }
  console.log(rows.join("\n"));
  if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, rows.join("\n")+"\n");
  if (results.length !== 4 || results.some(r => r.status !== "LOCAL_PASS")) process.exitCode = 1;
}
module.exports = {serve};
if (require.main === module) main().catch(error => {console.error("LOCAL_INFRASTRUCTURE_FAILURE", error); process.exitCode = 1;});
