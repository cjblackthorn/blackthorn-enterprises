"use strict";

/** Read-only mobile and desktop browser smoke test of public Blackthorn sites. */
const fs = require("node:fs");
const inventory = require("./site_inventory.json");
const {observe, violations, variantForUrl, documentEvidence} = require("./csp_policy.cjs");

const SITES = inventory.sites.flatMap(site => [site.url, ...site.aliases].map((url, i) =>
  [site.slug + (i ? "-alias-" + i : ""), site.label + (i ? " (" + new URL(url).hostname + ")" : ""), url, site.canonical || site.url]
));

function checkNavigation(start, expected, chain, finalUrl) {
  const allowed = new Set([new URL(start).hostname, new URL(expected).hostname]);
  const seen = new Set();
  for (const value of [...chain, finalUrl]) {
    const url = new URL(value);
    if (url.protocol !== "https:") return "INSECURE_REDIRECT";
    if (!allowed.has(url.hostname) || url.username || url.password || url.port) return "REDIRECT_MISMATCH";
  }
  if (chain.length > 9) return "REDIRECT_LIMIT";
  if (new URL(finalUrl).href !== new URL(expected).href) return "REDIRECT_MISMATCH";
  for (const value of chain) {
    if (seen.has(new URL(value).href)) return "REPEATED_NAVIGATION";
    seen.add(new URL(value).href);
  }
  return null;
}

// Only allowlisted response fields are retained. Never log cookies, tokens or query strings.
function responseEvidence(url, status, headers, atUtc) {
  const parsed = new URL(url);
  const ray = headers["cf-ray"] || "";
  return {atUtc, host:parsed.hostname, path:parsed.pathname, status,
    rayId:/^[a-f0-9]{8,32}(?:-[A-Z0-9]{2,8})?$/i.test(ray) ? ray : null,
    mitigated:headers["cf-mitigated"] === "challenge" ? "challenge" : null};
}

function categoryFor(outcome) {
  if (outcome === "PASS") return "PRODUCTION_PASS";
  if (outcome === "CHALLENGE_REVIEW") return "EDGE_SECURITY_CHALLENGE";
  if (outcome === "APPLICATION_REVIEW") return "APPLICATION_REVIEW";
  if (outcome === "HTTP_ERROR") return "HTTP_AVAILABILITY_REVIEW";
  if (["TLS_FAILED","INSECURE_REDIRECT","REDIRECT_MISMATCH","REDIRECT_LOOP","REDIRECT_LIMIT"].includes(outcome)) return "TRANSPORT_POLICY_FAILURE";
  return "INFRASTRUCTURE_OR_NAVIGATION_UNVERIFIED";
}

async function inspect(browser, slug, label, url, expected, mode) {
  const context = await browser.newContext({
    viewport: mode === "mobile" ? { width: 390, height: 844 } : { width: 1440, height: 900 },
    deviceScaleFactor: 1,
    isMobile: mode === "mobile",
    hasTouch: mode === "mobile",
    reducedMotion: "reduce",
    ignoreHTTPSErrors: false,
    serviceWorkers: "block"
  });
  // Block state-changing HTTP methods; do not submit forms or click external actions.
  await context.route("**/*", route =>
    ["GET", "HEAD"].includes(route.request().method()) ? route.continue() : route.abort()
  );
  await observe(context);
  const page = await context.newPage();
  const result = { site: label, slug, mode, url, expectedUrl: expected, redirectChain: [], navigationEvidence: [], startedAtUtc: new Date().toISOString(), outcome: "UNVERIFIED", detail: "", httpStatus: null, finalUrl: null, title: "", hasMain: false, hasH1: false, skipLink: "absent", horizontalOverflowPx: null, pageErrors: [] };
  page.on("response", response => {
    if (!response.request().isNavigationRequest()) return;
    try {
      if (response.request().frame() !== page.mainFrame()) return;
      if (result.navigationEvidence.length < 24)
        result.navigationEvidence.push(responseEvidence(response.url(), response.status(), response.headers(), new Date().toISOString()));
    } catch { /* frame may be unavailable on an early navigation */ }
  });
  page.on("pageerror", (error) => result.pageErrors.push(String(error).slice(0, 180)));
  try {
    const response = await page.goto(url, { waitUntil: "domcontentloaded", timeout: 18_000 });
    // DOMContentLoaded alone may precede stylesheet completion and cause false
    // mobile-overflow reports. Wait for the load event before measurements.
    try {
      await page.waitForLoadState("load", { timeout: 20_000 });
      result.loadState = "complete";
    } catch {
      result.loadState = "timeout";
    }
    // Allow one layout tick after fonts/styles resolve, without hiding network errors.
    await page.waitForTimeout(350);
    const finalUrl = page.url();
    const status = response ? response.status() : null;
    result.finalUrl = finalUrl;
    result.httpStatus = status;
    for (let request = response?.request(); request; request = request.redirectedFrom()) {
      result.redirectChain.unshift(request.url());
    }
    result.title = await page.title();
    const violation = checkNavigation(url, expected, result.redirectChain, finalUrl);
    const challenge = response?.headers()["cf-mitigated"] === "challenge" ||
      /^(just a moment|attention required)[.!…]*$/i.test(result.title.trim());
    if (challenge || violation) {
      result.outcome = challenge ? "CHALLENGE_REVIEW" : violation;
      result.detail = "Expected " + expected + "; HTTP " + status + "; got " + finalUrl.split("?")[0] +
        "; title: " + result.title.slice(0, 100);
      // Preserve path-level navigation evidence without logging query parameters.
      console.log("NAVIGATION DIAGNOSTIC", label, mode, result.outcome,
        JSON.stringify(result.redirectChain.map(value => {
          const parsed = new URL(value);
          return parsed.origin + parsed.pathname;
        })));
      return result;
    }
    if (!status || status < 200 || status >= 300) {
      result.outcome = status ? "HTTP_ERROR" : "NAVIGATION_UNVERIFIED";
      result.detail = "HTTP status " + status;
      return result;
    }
    // Passive CSP observation only: do not inject a candidate into production.
    const candidate=variantForUrl(finalUrl);
    if (candidate && status === 200 && (response.headers()["content-type"] || "").includes("text/html")) {
      const blocks=await page.evaluate(()=>[...document.querySelectorAll("script:not([src]),style")].flatMap(el=>{
        const type=(el.getAttribute("type")||"").toLowerCase().trim();
        const text=el.textContent;
        if(!text.trim()) return [];
        if(el.tagName==="STYLE") return [{kind:"style",text}];
        if(type && !["module","text/javascript","application/javascript","importmap"].includes(type)) return [];
        return [{kind:text.includes("/cdn-cgi/challenge-platform")||text.includes("cf_chl_opt")?"edge":"script",text}];
      }));
      // Only derived counts/hash and sanitized events are persisted, never source text.
      result.cspEvidence=documentEvidence(candidate,response.headers(),blocks,await violations(page));
      console.log("CSP_LIVE_OBSERVATION",JSON.stringify({site:label,mode,...result.cspEvidence}));
    }
    result.hasMain = await page.locator("main").count() > 0;
    result.hasH1 = await page.locator("h1").count() > 0;
    const skip = page.locator('a.skip-link, a.grc-skip-link').first();
    if (await skip.count() > 0) {
      await page.keyboard.press("Tab");
      const wasFocused = await skip.evaluate((el) => document.activeElement === el);
      result.skipLink = wasFocused ? "focusable-first" : "present-not-first-focus";
    }
    const width = await page.evaluate(() => document.documentElement.scrollWidth);
    result.horizontalOverflowPx = Math.max(0, width - (mode === "mobile" ? 390 : 1440));
    if (result.horizontalOverflowPx > 4) {
      result.overflowOffenders = await page.evaluate(() =>
        [...document.querySelectorAll("body *")].map((element) => {
          const box = element.getBoundingClientRect();
          const name = element.tagName.toLowerCase();
          const cls = typeof element.className === "string" ? element.className : "";
          return { tag: name, className: cls.slice(0, 70), id: element.id || "", right: Math.round(box.right), width: Math.round(box.width) };
        }).filter((entry) => entry.right > window.innerWidth + 4)
          .sort((a, b) => b.right - a.right).slice(0, 10)
      );
      console.log("OVERFLOW DIAGNOSTIC", label, mode, JSON.stringify(result.overflowOffenders));
    }
    // Observational image/resource telemetry: does not assume zero-byte cross-origin
    // resource timings mean an empty response, or that offscreen lazy images loaded.
    result.resourceEvidence = await page.evaluate(() => {
      const entries = performance.getEntriesByType("resource");
      const sameOrigin = entries.filter(resource => {
        try { return new URL(resource.name).origin === location.origin; }
        catch { return false; }
      });
      const transferred = sameOrigin.reduce((sum, r) => sum + (r.transferSize || 0), 0);
      const images = [...document.images];
      const brokenImages = images.filter(img => img.complete && img.naturalWidth === 0)
        .map(img => img.currentSrc || img.src).slice(0, 12);
      const loaded = images.filter(img => img.complete && img.naturalWidth > 0);
      const largest = sameOrigin.filter(r => r.transferSize > 0)
        .sort((a, b) => b.transferSize - a.transferSize).slice(0, 5)
        .map(r => ({ url: r.name, bytes: r.transferSize, type: r.initiatorType }));
      return {
        resourceCount: entries.length,
        sameOriginTimedBytes: transferred,
        loadedImageCount: loaded.length,
        totalImageElements: images.length,
        brokenLoadedImages: brokenImages,
        largestTimingVisibleResources: largest
      };
    });
    const warnings = [];
    if (result.loadState === "timeout") warnings.push("full resource load timed out (layout results may be incomplete)");
    if (!result.hasMain) warnings.push("no main landmark");
    if (!result.hasH1) warnings.push("no H1");
    if (result.skipLink !== "focusable-first") warnings.push("skip link: " + result.skipLink);
    if (result.horizontalOverflowPx > 4) warnings.push("horizontal overflow: " + result.horizontalOverflowPx + "px");
    if (result.pageErrors.length) warnings.push(result.pageErrors.length + " uncaught JS page error(s)");
    if (result.resourceEvidence.brokenLoadedImages.length) warnings.push(result.resourceEvidence.brokenLoadedImages.length + " broken loaded image(s)");
    result.outcome = result.loadState === "timeout" ? "RESOURCE_LOAD_UNVERIFIED" : warnings.length ? "APPLICATION_REVIEW" : "PASS";
    result.detail = warnings.length ? warnings.join("; ") : "HTML rendered; landmarks and basic keyboard/mobile checks passed";
    if (mode === "mobile" && !slug.includes("-alias-") && process.env.GITHUB_EVENT_NAME !== "pull_request") {
      try { await page.screenshot({ path: "browser-artifacts/" + slug + "-mobile.png", fullPage: false, timeout: 8_000 }); }
      catch (error) { result.detail += "; screenshot unavailable"; }
    }
  } catch (error) {
    result.outcome = /ERR_TOO_MANY_REDIRECTS/i.test(String(error)) ? "REDIRECT_LOOP" : /certificate|ERR_CERT|SSL|CERT_/i.test(String(error)) ? "TLS_FAILED" : "NAVIGATION_UNVERIFIED";
    result.detail = String(error).replace(/\s+/g, " ").slice(0, 280);
  } finally {
    result.finishedAtUtc = new Date().toISOString();
    result.category = categoryFor(result.outcome);
    // Keep only path-level redirect evidence; exact URLs were used for validation.
    result.redirectChain = result.redirectChain.map(value => { const u = new URL(value); return u.origin + u.pathname; });
    if (result.finalUrl) { const u = new URL(result.finalUrl); result.finalUrl = u.origin + u.pathname; }
    await context.close();
  }
  return result;
}

async function main() {
  fs.mkdirSync("browser-artifacts", { recursive: true });
  const { chromium } = require("playwright");
  const browser = await chromium.launch({ headless: true });
  const results = [];
  try {
    for (const [slug, label, url, expected] of SITES) {
      for (const mode of ["desktop", "mobile"]) {
        const result = await inspect(browser, slug, label, url, expected, mode);
        results.push(result);
        console.log(label, mode, result.category, result.outcome, result.detail);
        if (result.category === "EDGE_SECURITY_CHALLENGE") {
          console.log("EDGE_CHALLENGE_EVIDENCE", JSON.stringify({site:label,mode,startedAtUtc:result.startedAtUtc,
            finishedAtUtc:result.finishedAtUtc,responses:result.navigationEvidence}));
        }
        if (result.outcome !== "PASS") console.log("::warning title=Browser QA - " + label + " " + mode + "::" + result.outcome + " " + result.detail.replaceAll("%", " percent "));
      }
    }
  } finally {
    await browser.close();
  }

  fs.writeFileSync("browser-artifacts/results.json", JSON.stringify({ at_utc: new Date().toISOString(), results }, null, 2) + "\n");
  const lines = [
    "## Read-only browser smoke tests",
    "",
    "Chromium desktop (1440px) and mobile (390px), reduced-motion preference, strict HTTPS. Checks navigation, H1/main landmark, first keyboard skip link, horizontal overflow, uncaught page errors, and images that finished loading but failed. Passive performance-resource data is recorded as diagnostic evidence only.",
    "",
    "| Site | Desktop | Mobile | Notes |",
    "| --- | --- | --- | --- |"
  ];
  for (let i = 0; i < results.length; i += 2) {
    const desktop = results[i];
    const mobile = results[i + 1];
    const note = [desktop, mobile].filter(x => x.outcome !== "PASS").map(x => x.mode + ": " + x.detail).join(" / ").replaceAll("|", "/").slice(0, 300);
    lines.push("| " + desktop.site + " | " + desktop.outcome + " | " + mobile.outcome + " | " + (note || "No smoke-test findings") + " |");
  }
  const categories = {};
  for (const r of results) categories[r.category] = (categories[r.category] || 0) + 1;
  lines.push("", "### Outcome classification", "", ...Object.entries(categories).map(([k,v]) => "- " + k + ": " + v),
    "", "### Edge challenge correlation (UTC)", "", "| Site | Mode | Timestamp UTC | Host | HTTP | Ray ID |", "| --- | --- | --- | --- | --- | --- |");
  for (const r of results.filter(r => r.category === "EDGE_SECURITY_CHALLENGE")) {
    const entries = r.navigationEvidence.filter(e => e.mitigated || e.status === 403);
    for (const e of entries) lines.push("| " + [r.site,r.mode,e.atUtc,e.host,e.status,e.rayId || "not supplied"].join(" | ") + " |");
    if (!entries.length) lines.push("| " + [r.site,r.mode,r.startedAtUtc,"not captured",r.httpStatus,"not supplied"].join(" | ") + " |");
  }
  lines.push("", "A challenge is neither an application pass nor an outage; correlate Ray ID and UTC time with Security Events. No challenge bypass attempted.");
  lines.push("", "### CSP observation (not enforcement certification)", "",
    "| Site | Mode | Candidate | Header state | Edge | Inline hash review |",
    "|---|---|---|---|---|---|");
  for (const r of results) {
    const e=r.cspEvidence;
    lines.push("| "+[r.site,r.mode,e?.variant||"unverified",e?.headerState||"not observed",e?.edgeCompatibility||r.category,e?.unmatchedInline??"unknown"].join(" | ")+" |");
  }
  lines.push("", "No candidate is injected into a public page. Header/hash observations and challenges are diagnostic, not a rollout approval.");
  lines.push("", "### Passive asset evidence (unthrottled CI)", "",
    "| Site | Images loaded / page elements | Broken loaded images | Timing-visible same-origin KiB |",
    "| --- | ---: | ---: | ---: |");
  for (const result of results.filter(item => item.mode === "desktop")) {
    const e = result.resourceEvidence;
    if (!e) { lines.push("| " + result.site + " | unverified | unverified | unverified |"); continue; }
    const kb = Math.round(e.sameOriginTimedBytes / 1024);
    lines.push("| " + result.site + " | " + e.loadedImageCount + " / " +
      e.totalImageElements + " | " + e.brokenLoadedImages.length + " | " + kb + " |");
  }
  lines.push("", "Resource timing bytes are an **incomplete lower bound** (cross-origin resources and cached responses may be excluded). Offscreen lazy images may not have loaded. This is not LCP, a Lighthouse score, bandwidth simulation, or a complete asset audit.",
    "", "This is **not** a WCAG audit, user consent/form submission test, performance benchmark, or production security assessment. Noncritical findings belong in [queue #4](https://github.com/cjblackthorn/blackthorn-enterprises/issues/4). Tropical Plants HTTPS enforcement was fixed and independently verified in [closed issue #14](https://github.com/cjblackthorn/blackthorn-tropicals/issues/14).");
  if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, lines.join("\n") + "\n");
  console.log(lines.join("\n"));
  // PRs remain observational; scheduled/dispatch transport violations fail explicitly.
  if (process.env.GITHUB_EVENT_NAME !== "pull_request" &&
      results.some(r => ["TLS_FAILED", "INSECURE_REDIRECT", "REDIRECT_MISMATCH", "REDIRECT_LOOP", "REDIRECT_LIMIT"].includes(r.outcome))) {
    process.exitCode = 1;
  }
}

module.exports = { SITES, checkNavigation, responseEvidence, categoryFor };
if (require.main === module) main().catch((error) => { console.error(error); process.exitCode = 1; });
