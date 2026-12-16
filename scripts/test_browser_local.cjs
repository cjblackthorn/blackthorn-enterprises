const {test} = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const {serve} = require("./browser_local.cjs");

test("loopback server serves static assets but rejects writes, hidden files and escaped symlinks", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "blackthorn-local-"));
  const root = path.join(dir, "site");
  fs.mkdirSync(root);
  fs.writeFileSync(path.join(root,"index.html"), "<h1>Local</h1>");
  fs.writeFileSync(path.join(root,".env"), "not served");
  fs.writeFileSync(path.join(dir,"outside.html"), "outside");
  fs.symlinkSync(path.join(dir,"outside.html"),path.join(root,"escape.html"));
  const server = await serve(root);
  try {
    assert.match(server.origin, /^http:\/\/127\.0\.0\.1:\d+$/);
    assert.equal(await (await fetch(server.origin)).text(), "<h1>Local</h1>");
    assert.equal((await fetch(server.origin,{method:"POST"})).status,403);
    assert.equal((await fetch(server.origin+"/.env")).status,403);
    assert.equal((await fetch(server.origin+"/escape.html")).status,404);
    assert.equal((await fetch(server.origin+"/missing.html")).status,404);
  } finally { await server.close(); fs.rmSync(dir,{recursive:true,force:true}); }
});

test("candidate header is report-only on HTML, including directory pages, not assets", async()=>{
  const {HEADER,policy}=require("./csp_policy.cjs");
  const root=fs.mkdtempSync(path.join(os.tmpdir(),"csp-qa-"));
  fs.mkdirSync(path.join(root,"lyrics"));
  fs.writeFileSync(path.join(root,"index.html"),"<h1>Home</h1>");
  fs.writeFileSync(path.join(root,"lyrics","index.html"),"<h1>Lyrics</h1>");
  fs.writeFileSync(path.join(root,"styles.css"),"body {}");
  const server=await serve(root,policy("glass-thorns"));
  try {
    for(const route of ["/","/lyrics/"]) {
      const r=await fetch(server.origin+route);
      assert.equal(r.status,200);
      assert.equal(r.headers.get(HEADER),policy("glass-thorns"));
      assert.equal(r.headers.get("Content-Security-Policy"),null);
    }
    const css=await fetch(server.origin+"/styles.css");
    assert.equal(css.status,200);
    assert.equal(css.headers.get(HEADER),null);
  } finally {await server.close();fs.rmSync(root,{recursive:true,force:true});}
});

test("strict enforcement is optional and confined to local HTML responses", async () => {
  const {HEADER, policy} = require("./csp_policy.cjs");
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "csp-enforce-"));
  fs.writeFileSync(path.join(root, "index.html"), "<h1>Home</h1>");
  fs.writeFileSync(path.join(root, "site.js"), "console.log('local')");
  const server = await serve(root, policy("enterprises"), true);
  try {
    const html = await fetch(server.origin);
    assert.equal(html.headers.get("Content-Security-Policy"), policy("enterprises"));
    assert.equal(html.headers.get(HEADER), null);
    assert.doesNotMatch(policy("enterprises"), /sha256-/);
    const js = await fetch(server.origin + "/site.js");
    assert.equal(js.headers.get("Content-Security-Policy"), null);
  } finally { await server.close(); fs.rmSync(root, {recursive:true,force:true}); }
});
