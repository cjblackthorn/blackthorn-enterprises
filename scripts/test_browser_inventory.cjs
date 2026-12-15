const { test } = require("node:test");
const assert = require("node:assert/strict");
const { SITES, checkNavigation } = require("./browser_smoke.cjs");

const alias = "https://www.glassandthorns.art/";
const canonical = "https://glassandthorns.art/";

test("all 16 custom hostnames and both Pages targets are unique", () => {
  assert.equal(SITES.length, 18);
  assert.equal(new Set(SITES.map(s => s[2])).size, 18);
  assert.equal(new Set(SITES.map(s => s[0])).size, 18);
  assert.equal(SITES.filter(s => new URL(s[2]).hostname !== "cjblackthorn.github.io").length, 16);
});
test("canonical redirect passes", () => assert.equal(checkNavigation(alias, canonical, [alias, canonical], canonical), null));
test("wrong destination fails", () => assert.equal(checkNavigation(alias, canonical, [alias], alias), "REDIRECT_MISMATCH"));
test("insecure hop fails", () => assert.equal(checkNavigation(alias, canonical, [alias, "http://glassandthorns.art/"], canonical), "INSECURE_REDIRECT"));
test("external host fails", () => assert.equal(checkNavigation(alias, canonical, [alias, "https://example.org/"], canonical), "REDIRECT_MISMATCH"));
test("completed navigation with repeated URL is a review, not a confirmed loop", () => assert.equal(checkNavigation(alias, canonical, [alias, canonical, alias], canonical), "REPEATED_NAVIGATION"));

test("inherited Pages domain is explicit and still checked", () => {
  const [, , start, expected] = SITES.find(s => s[0] === "glass-rose");
  assert.equal(start, "https://cjblackthorn.github.io/glass-rose-collective/");
  assert.equal(expected, "https://blackthornfieldnotes.ink/glass-rose-collective/");
  assert.equal(checkNavigation(start, expected, [start, expected], expected), null);
});
