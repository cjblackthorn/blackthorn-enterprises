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
