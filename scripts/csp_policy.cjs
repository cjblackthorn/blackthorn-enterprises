"use strict";
const {createHash} = require("node:crypto");
const definitions = require("./csp_policies.json");
const HEADER = "Content-Security-Policy-Report-Only";
const hashSource = value => "'sha256-" + createHash("sha256").update(value, "utf8").digest("base64") + "'";
function allVariants() {
  return {...definitions.sites, ...definitions.pathVariants};
}
function pathMatches(pathname, prefix) {
  return pathname === prefix || pathname.startsWith(prefix + "/");
}
function variantForUrl(value) {
  const u = new URL(value);
  if (u.protocol !== "https:" || u.username || u.password || u.port) return null;
  if (pathMatches(u.pathname,"/cdn-cgi") || pathMatches(u.pathname,"/.well-known")) return null;
  const matches = Object.entries(allVariants()).filter(([,s]) =>
    s.hosts.includes(u.hostname) && (!s.pathPrefix || pathMatches(u.pathname,s.pathPrefix)) &&
    (!s.excludePathPrefix || !pathMatches(u.pathname,s.excludePathPrefix)));
  if (matches.length > 1) throw new Error("Overlapping CSP candidate scopes");
  return matches[0]?.[0] || null;
}
function directives(slug) {
  const site = allVariants()[slug];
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
const policyHash = value => createHash("sha256").update(value,"utf8").digest("hex");
function validatePolicyHash(slug) {
  if (policyHash(policy(slug)) !== allVariants()[slug].policySha256)
    throw new Error("Candidate policy hash drift: " + slug);
}
function documentEvidence(slug, headers, blocks, events=[]) {
  validatePolicyHash(slug);
  const spec=allVariants()[slug], d=directives(slug);
  let edgeBlocks=0, unmatchedInline=0, observedInline=0;
  for (const b of blocks) {
    if (b.kind==="edge") { edgeBlocks++; continue; }
    if (!["script","style"].includes(b.kind)) continue;
    observedInline++;
    if (!d[b.kind+"-src"].includes(hashSource(b.text))) unmatchedInline++;
  }
  const report= headers["content-security-policy-report-only"];
  const enforced= headers["content-security-policy"];
  const reportHash=report ? policyHash(report) : null;
  const headerState=enforced ? "UNEXPECTED_ENFORCEMENT" : report ?
    (reportHash===spec.policySha256 ? "REPORT_ONLY_MATCH" : "REPORT_ONLY_HASH_DRIFT") :
    (spec.rolloutClassification==="PILOT_ACTIVE" ? "PILOT_HEADER_MISSING" : "CANDIDATE_NOT_DEPLOYED");
  return {variant:slug,rolloutStage:spec.rolloutStage,rolloutClassification:spec.rolloutClassification,
    candidateHash:spec.policySha256,observedReportOnlyHash:reportHash,headerState,
    observedInline,unmatchedInline,edgeBlocks,edgeCompatibility:spec.edgeChallengeReview||edgeBlocks?"EDGE_REVIEW":"NOT_CERTIFIED",
    policyObservation:unmatchedInline?"INLINE_HASH_REVIEW":events.length?"CSP_REPORT_REVIEW":"NO_OBSERVED_CONFLICT",
    events};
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
module.exports={definitions,HEADER,hashSource,directives,policy,policyHash,allVariants,variantForUrl,validatePolicyHash,documentEvidence,safeViolation,observe,violations};
