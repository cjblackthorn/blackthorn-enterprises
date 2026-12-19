"use strict";
// Browser-only candidate headers; no network requests to real external websites.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const {definitions, HEADER, hashSource, directives, policy, allVariants, validatePolicyHash, observe, violations} = require("./csp_policy.cjs");
const {serve} = require("./browser_local.cjs");
const allowed = "window.allowedCspFixture = true;";
const denied = "window.deniedCspFixture = true;";
const localOrigin = "https://csp-fixture.invalid";
const controlPolicy = "default-src 'none'; script-src " + hashSource(allowed) + ";";
const html = (body) => "<!doctype html><html><head><title>CSP local fixture</title></head><body>"+body+"</body></html>";
const scripts = "<script>"+allowed+"</script><script>"+denied+"</script>";
async function contextFor(browser, mode) {
  const context = await browser.newContext({serviceWorkers:"block", viewport:mode==="mobile"?{width:390,height:844}:{width:1440,height:900}, isMobile:mode==="mobile", hasTouch:mode==="mobile"});
  await observe(context);
  return context;
}
async function controls(browser) {
  for (const [name, header, executes, disposition] of [
    ["no-policy",null,true,null], ["report-only",HEADER,true,"report"], ["enforce","Content-Security-Policy",false,"enforce"]
  ]) {
    const context = await contextFor(browser,"desktop");
    try {
      await context.route("**/*", route => {
        const request=route.request();
        if(request.url()!==localOrigin+"/" || request.method()!=="GET") return route.abort();
        return route.fulfill({status:200,contentType:"text/html",headers:header?{[header]:controlPolicy}:{},body:html(scripts)});
      });
      const page=await context.newPage();
      await page.goto(localOrigin+"/");
      if(disposition) await page.waitForFunction(d=>window.__cspQaEvents.some(e=>e.disposition===d && e.blockedURI==="inline"),disposition);
      assert.equal(await page.evaluate(()=>!!window.allowedCspFixture),true);
      assert.equal(await page.evaluate(()=>!!window.deniedCspFixture),executes);
      const events=await violations(page);
      if(!disposition) assert.deepEqual(events,[]);
      else assert.ok(events.some(e=>e.blocked==="inline"&&e.disposition===disposition&&e.directive.startsWith("script-src")));
      console.log("CSP_CONTROL_PASS",name,JSON.stringify(events));
    } finally {await context.close();}
  }
}
async function siteFixture(browser, slug, mode) {
  const context=await contextFor(browser,mode);
  try {
    validatePolicyHash(slug);
    const d=directives(slug);
    const approved = d["script-src"].filter(v=>v.startsWith("https://"));
    const approvedStyles=d["style-src"].filter(v=>v.startsWith("https://"));
    const unknown="https://unexpected-csp-fixture.invalid";
    const expectedScriptOrigins=[localOrigin,...approved,unknown];
    const mockScripts=new Map(expectedScriptOrigins.map((o,i)=>[o+"/test.js","window.mockScripts=(window.mockScripts||[]).concat("+i+");"]));
    const mockStyles=new Set(approvedStyles.map(o=>o+"/test.css"));
    const approvedImages=d["img-src"].filter(v=>v.startsWith("https://"));
    const approvedConnect=d["connect-src"].filter(v=>v.startsWith("https://"));
    const mockImages=new Set(approvedImages.map(o=>o+"/pixel.svg"));
    const mockConnect=new Set(approvedConnect.map(o=>o+"/probe"));
    const checks=approvedConnect.map(o=>"fetch("+JSON.stringify(o+"/probe")+",{method:'GET'}).then(r=>r.ok)");
    mockScripts.set(localOrigin+"/test.js",mockScripts.get(localOrigin+"/test.js")+
      ";window.mockConnect=Promise.all(["+checks.join(",")+"]).then(v=>window.connectPassed=v.every(Boolean));");
    const body=expectedScriptOrigins.map(o=>'<script src="'+o+'/test.js"></script>').join("")+
      [...mockStyles].map(u=>'<link rel="stylesheet" href="'+u+'">').join("")+
      [...mockImages].map(u=>'<img class="fixture-image" src="'+u+'" alt="fixture">').join("")+
      '<button id="fixture" onclick="window.fixtureClick=true" style="color:red">Test</button>';
    // Every request is fulfilled locally from in-memory fixtures or aborted; no request.continue().
    await context.route("**/*",route=>{
      const req=route.request(), u=req.url();
      if(req.method()!=="GET") return route.abort();
      if(u===localOrigin+"/") return route.fulfill({status:200,contentType:"text/html",headers:{[HEADER]:policy(slug)},body:html(body)});
      if(mockScripts.has(u)) return route.fulfill({status:200,contentType:"application/javascript",body:mockScripts.get(u)});
      if(mockStyles.has(u)) return route.fulfill({status:200,contentType:"text/css",body:"body{background:white}"});
      if(mockImages.has(u)) return route.fulfill({status:200,contentType:"image/svg+xml",body:'<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"/>'});
      if(mockConnect.has(u)) return route.fulfill({status:200,headers:{"access-control-allow-origin":localOrigin},body:"ok"});
      return route.abort();
    });
    const page=await context.newPage();
    const response=await page.goto(localOrigin+"/",{waitUntil:"load"});
    assert.equal(response.headers()["content-security-policy-report-only"],policy(slug));
    assert.equal(response.headers()["content-security-policy"],undefined);
    await page.locator("#fixture").click();
    assert.equal(await page.evaluate(()=>window.fixtureClick),true);
    assert.deepEqual(await page.evaluate(()=>window.mockScripts),expectedScriptOrigins.map((_,i)=>i));
    await page.waitForFunction(()=>window.connectPassed===true);
    assert.equal(await page.locator(".fixture-image").count(),approvedImages.length);
    assert.ok(await page.locator(".fixture-image").evaluateAll(nodes=>nodes.every(img=>img.complete&&img.naturalWidth===1)));
    await page.waitForFunction(()=>window.__cspQaEvents.some(e=>e.blockedURI.includes("unexpected-csp-fixture.invalid"))&&
      window.__cspQaEvents.some(e=>e.effectiveDirective==="script-src-attr")&&window.__cspQaEvents.some(e=>e.effectiveDirective==="style-src-attr"));
    const events=await violations(page);
    assert.ok(events.some(e=>e.blocked===unknown&&e.directive.startsWith("script-src")&&e.disposition==="report"));
    for(const origin of [...approved,...approvedStyles,...approvedImages,...approvedConnect,localOrigin]) assert.ok(!events.some(e=>e.blocked===origin),"Approved origin unexpectedly reported: "+origin);
    assert.ok(events.every(e=>e.disposition==="report"));
    return {slug,mode,status:"SYNTHETIC_POLICY_PASS",rolloutStage:allVariants()[slug].rolloutStage,rolloutClassification:allVariants()[slug].rolloutClassification,policySha256:allVariants()[slug].policySha256,events};
  } finally {await context.close();}
}
async function glassSource(browser,root,mode) {
  const server=await serve(root,policy("glass-thorns"));
  const context=await contextFor(browser,mode);
  try {
    await context.route("**/*",route=>{
      const r=route.request();
      return new URL(r.url()).origin===server.origin && ["GET","HEAD"].includes(r.method())?route.continue():route.abort();
    });
    const page=await context.newPage();
    const result=[];
    for(const p of definitions.sites["glass-thorns"].paths) {
      const response=await page.goto(server.origin+p,{waitUntil:"load"});
      assert.equal(response.status(),200);
      assert.equal(response.headers()["content-security-policy-report-only"],policy("glass-thorns"));
      assert.ok(await page.locator("h1").count()>0);
      if(p==="/") {
        const year=page.locator("#year");
        assert.equal(await year.innerText(),String(new Date().getFullYear()));
      }
      const blocks=await page.evaluate(()=>({scripts:[...document.querySelectorAll("script:not([src])")].filter(s=>!s.type||s.type==="module"||s.type==="text/javascript").map(s=>s.textContent),styles:[...document.querySelectorAll("style")].map(s=>s.textContent)}));
      const expected=directives("glass-thorns");
      for(const body of blocks.scripts) assert.ok(expected["script-src"].includes(hashSource(body)),"Glass inline script hash drift");
      for(const body of blocks.styles) assert.ok(expected["style-src"].includes(hashSource(body)),"Glass inline style hash drift");
      await page.waitForTimeout(150);
      const events=await violations(page);
      assert.deepEqual(events, [], "Glass local source CSP violations");
      result.push({path:p,events,status:"LOCAL_NO_OBSERVED_VIOLATIONS"});
    }
    return {slug:"glass-thorns",mode,status:"LOCAL_SOURCE_PASS",pages:result};
  } finally {await context.close();await server.close();}
}
async function main() {
  const {chromium}=require("playwright");
  const browser=await chromium.launch({headless:true});
  const results=[];
  try {
    await controls(browser);
    for (const slug of Object.keys(allVariants())) for(const mode of ["desktop","mobile"])
      results.push(await siteFixture(browser,slug,mode));
    if(!process.argv[2]) throw new Error("Glass & Thorns local source checkout required");
    for(const mode of ["desktop","mobile"]) results.push(await glassSource(browser,process.argv[2],mode));
  } finally {await browser.close();}
  for(const r of results) console.log("CSP_RESULT",JSON.stringify(r));
  const rows=["## CSP candidate QA (synthetic/local only, not production enforcement)","","| Policy variant | Viewport | Result | Rollout |","|---|---|---|---|",...results.map(r=>"| "+r.slug+" | "+r.mode+" | "+r.status+" | "+(r.rolloutClassification || "PILOT_LOCAL_SOURCE")+" |")];
  rows.push("","Cloudflare edge, full site interactions and third-party services are not proven by synthetic fixtures. Known/observed violations require review before enforcement.");
  if(process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY,rows.join("\n")+"\n");
}
module.exports={controls,siteFixture,glassSource};
if(require.main===module) main().catch(e=>{console.error("CSP_QA_FAILURE",e.message);process.exitCode=1;});
