"use strict";
const {test} = require("node:test");
const assert = require("node:assert/strict");
const {definitions,HEADER,hashSource,directives,policy,safeViolation} = require("./csp_policy.cjs");
const inventory = require("./site_inventory.json");
test("exact nine sites and sixteen custom hosts; Pages coverage untouched",()=>{
  const expected = inventory.sites.flatMap(s=>[s.url,...s.aliases]).map(u=>new URL(u).hostname).filter(h=>h!=="cjblackthorn.github.io").sort();
  const actual=Object.values(definitions.sites).flatMap(s=>s.hosts).sort();
  assert.equal(Object.keys(definitions.sites).length,9);
  assert.equal(new Set(actual).size,16);
  assert.deepEqual(actual,expected);
  assert.equal(inventory.sites.flatMap(s=>[s.url,...s.aliases]).length,18);
});
test("strict diagnostic policies, no remote collector, wildcard, dynamic nonce or unsafe allowances",()=>{
  assert.equal(HEADER,"Content-Security-Policy-Report-Only");
  assert.equal(definitions.mode,"report-only");
  for (const slug of Object.keys(definitions.sites)) {
    const d=directives(slug), p=policy(slug);
    assert.doesNotMatch(p,/unsafe-inline|unsafe-eval|report-uri|report-to|nonce-|upgrade-insecure-requests|\*/);
    for(const k of ["script-src-attr","object-src","base-uri","frame-src","worker-src","style-src-attr"]) assert.deepEqual(d[k],["'none'"]);
    assert.deepEqual(d["frame-ancestors"],["'self'"]);
    for(const [k,values] of Object.entries(d)) {
      assert.ok(values.length>0,k);
      assert.ok(!values.includes("'none'")||values.length===1,k);
      for(const v of values) assert.match(v,/^'(?:self|none|sha256-[A-Za-z0-9+/]{43}=)'$|^https:\/\/[a-z0-9.-]+$/);
    }
  }
});
test("external origins and form exceptions restricted to intended sites",()=>{
  for(const slug of Object.keys(definitions.sites)) {
    const d=directives(slug);
    assert.deepEqual(d["form-action"],slug==="field-notes"?["https://api.follow.it"]:slug==="tropicals"?["'self'"]:["'none'"]);
    assert.equal(d["script-src"].includes("https://static.cloudflareinsights.com"),slug==="field-notes");
    assert.equal(d["connect-src"].includes("https://cloudflareinsights.com"),slug==="field-notes");
    assert.equal(d["img-src"].includes("https://follow.it"),slug==="field-notes");
    assert.equal(d["style-src"].includes("https://fonts.googleapis.com"),["personal","thorns2roses"].includes(slug));
    assert.equal(d["font-src"].includes("https://fonts.gstatic.com"),["personal","thorns2roses"].includes(slug));
  }
});
test("challenge review remains explicit and no production nonce is fabricated",()=>{
  assert.deepEqual(Object.entries(definitions.sites).filter(([,s])=>s.edgeChallengeReview).map(([s])=>s),["enterprises","tropicals"]);
});
test("hash exact bytes and no mutation between policies",()=>{
  assert.equal(hashSource(""),"'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='");
  assert.notEqual(hashSource("x"),hashSource("x\n"));
  directives("glass-thorns")["script-src"].push("bad");
  assert.ok(!policy("glass-thorns").includes("bad"));
  assert.throws(()=>policy("unlisted"));
});
test("redaction excludes paths, query strings, code samples and source URLs",()=>{
  assert.deepEqual(safeViolation({effectiveDirective:"script-src-elem",blockedURI:"https://example.com/private?secret=abc",disposition:"report",sample:"private",sourceFile:"https://example.com/secret"}),{directive:"script-src-elem",blocked:"https://example.com",disposition:"report"});
});
