"use strict";
const {test} = require("node:test");
const assert = require("node:assert/strict");
const {definitions,HEADER,hashSource,directives,policy,policyHash,allVariants,variantForUrl,validatePolicyHash,documentEvidence,safeViolation} = require("./csp_policy.cjs");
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
  for (const slug of Object.keys(allVariants())) {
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
  for(const slug of Object.keys(allVariants())) {
    const d=directives(slug);
    assert.deepEqual(d["form-action"],slug==="field-notes"?["https://api.follow.it"]:slug==="tropicals"?["'self'"]:["'none'"]);
    assert.equal(d["script-src"].includes("https://static.cloudflareinsights.com"),["field-notes","glass-thorns"].includes(slug));
    assert.equal(d["connect-src"].includes("https://cloudflareinsights.com"),slug==="field-notes");
    assert.equal(d["img-src"].includes("https://follow.it"),slug==="field-notes");
    assert.equal(d["style-src"].includes("https://fonts.googleapis.com"),["personal","thorns2roses","glass-rose-path"].includes(slug));
    assert.equal(d["font-src"].includes("https://fonts.gstatic.com"),["personal","thorns2roses","glass-rose-path"].includes(slug));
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

test("ten exact SHA-256 policy locks and disjoint path scopes",()=>{
  assert.equal(Object.keys(allVariants()).length,10);
  for (const [slug,s] of Object.entries(allVariants())) {
    assert.match(s.policySha256,/^[0-9a-f]{64}$/);
    validatePolicyHash(slug);
    for(const host of s.hosts) for(const path of s.paths)
      assert.equal(variantForUrl("https://"+host+path),slug);
    assert.match(s.responseRuleExpression,/http.response.code eq 200/);
    assert.match(s.responseRuleExpression,/cf-mitigated/);
  }
  for(const host of definitions.sites["field-notes"].hosts) {
    for(const path of ["/glass-rose-collective","/glass-rose-collective/","/glass-rose-collective/artists/"])
      assert.equal(variantForUrl("https://"+host+path),"glass-rose-path");
    for(const path of ["/","/glass-rose-collective-other/","/news/"])
      assert.equal(variantForUrl("https://"+host+path),"field-notes");
  }
  for(const path of ["/cdn-cgi/anything","/.well-known/acme-challenge/x"]) assert.equal(variantForUrl("https://blackthorn.enterprises"+path),null);
  assert.equal(variantForUrl("https://cjblackthorn.github.io/glass-rose-collective/"),null);
  assert.equal(variantForUrl("http://blackthorn.enterprises/"),null);
  assert.throws(()=>validatePolicyHash("unknown"));
});
test("classify pilot, candidate, drift, unexpected enforcement and edge without source disclosure",()=>{
  const pilot=policy("glass-thorns");
  assert.equal(documentEvidence("glass-thorns",{"content-security-policy-report-only":pilot},[]).headerState,"REPORT_ONLY_MATCH");
  assert.equal(documentEvidence("glass-thorns",{},[]).headerState,"PILOT_HEADER_MISSING");
  assert.equal(documentEvidence("technerd",{},[]).headerState,"CANDIDATE_NOT_DEPLOYED");
  assert.equal(documentEvidence("technerd",{"content-security-policy-report-only":pilot},[]).headerState,"REPORT_ONLY_HASH_DRIFT");
  assert.equal(documentEvidence("technerd",{"content-security-policy":pilot},[]).headerState,"UNEXPECTED_ENFORCEMENT");
  const e=documentEvidence("enterprises",{},[{kind:"edge",text:"dynamic injection"}, {kind:"script",text:"unexpected app code"}, {kind:"data",text:"JSON data"}]);
  assert.equal(e.edgeCompatibility,"EDGE_REVIEW"); assert.equal(e.unmatchedInline,1); assert.equal(e.edgeBlocks,1);
  assert.equal(e.policyObservation,"INLINE_HASH_REVIEW");
  assert.doesNotMatch(JSON.stringify(e),/dynamic injection|unexpected app code|JSON data/);
  assert.equal(documentEvidence("tropicals",{},[]).edgeCompatibility,"EDGE_REVIEW");
  assert.equal(policyHash(pilot),allVariants()["glass-thorns"].policySha256);
  assert.notEqual(policyHash(pilot+" "),policyHash(pilot));
});
test("only Glass and Rootworks retain stable script hashes; only Glass style hash",()=>{
  for(const slug of Object.keys(allVariants())) {
    assert.equal(directives(slug)["script-src"].filter(x=>x.startsWith("'sha256-")).length,["glass-thorns","rootworks"].includes(slug)?1:0);
    assert.equal(directives(slug)["style-src"].filter(x=>x.startsWith("'sha256-")).length,slug==="glass-thorns"?1:0);
  }
  assert.equal(allVariants()["glass-thorns"].rolloutClassification,"PILOT_ACTIVE");
  assert.equal(Object.values(allVariants()).filter(x=>x.rolloutClassification==="EDGE_REVIEW").length,2);
  assert.equal(Object.values(allVariants()).filter(x=>x.rolloutClassification==="REPORT_ONLY_CANDIDATE").length,7);
});

test("Glass pilot analytics allowance is script-only, without new connect origins",()=>{
  const d=directives("glass-thorns");
  assert.deepEqual(d["connect-src"],["'self'"]);
  assert.equal(d["script-src"].filter(x=>x.startsWith("https://")).join(" "), "https://static.cloudflareinsights.com");
});
