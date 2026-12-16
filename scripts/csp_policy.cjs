"use strict";
const {createHash} = require("node:crypto");
const definitions = require("./csp_policies.json");
const HEADER = "Content-Security-Policy-Report-Only";
const hashSource = value => "'sha256-" + createHash("sha256").update(value, "utf8").digest("base64") + "'";
function directives(slug) {
  const site = definitions.sites[slug];
  if (!site) throw new Error("Unknown CSP site: " + slug);
  const result = Object.fromEntries(Object.entries(definitions.baseline).map(([k,v])=>[k,[...v]]));
  for (const [k,v] of Object.entries(site.replace || {})) result[k] = [...v];
  for (const [k,v] of Object.entries(site.add || {})) {
    if (!result[k]) throw new Error("Unknown baseline directive: " + k);
    result[k] = [...new Set([...result[k], ...v])];
  }
  return result;
}
function policy(slug) {
  return Object.entries(directives(slug)).map(([k,v])=>k+" "+v.join(" ")).join("; ")+";";
}
// Do not retain samples, source file URLs, query strings, cookies or page text.
function safeViolation(event) {
  let blocked = "other";
  if (["inline","eval","wasm-eval","data","blob"].includes(event.blockedURI)) blocked=event.blockedURI;
  else {
    try { const u = new URL(event.blockedURI); if (["http:","https:"].includes(u.protocol)) blocked=u.origin; } catch {}
  }
  const directive=/^[a-z-]{1,60}$/.test(event.effectiveDirective) ? event.effectiveDirective : "unknown";
  return {directive, blocked, disposition:event.disposition==="enforce"?"enforce":"report"};
}
async function observe(context) {
  await context.addInitScript(() => {
    window.__cspQaEvents = [];
    document.addEventListener("securitypolicyviolation", e => {
      if (window.__cspQaEvents.length < 200)
        window.__cspQaEvents.push({effectiveDirective:e.effectiveDirective,blockedURI:e.blockedURI,disposition:e.disposition});
    });
  });
}
async function violations(page) {
  return (await page.evaluate(()=>window.__cspQaEvents || [])).map(safeViolation);
}
module.exports={definitions,HEADER,hashSource,directives,policy,safeViolation,observe,violations};
