const { test } = require("node:test");
const assert = require("node:assert/strict");
const { SITES, checkNavigation, responseEvidence, categoryFor } = require("./browser_smoke.cjs");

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

test("challenge correlation retains only safe fields and UTC timestamp", () => {
  assert.deepEqual(responseEvidence("https://www.glassandthorns.art/a?secret=example", 403,
    {"cf-ray":"a6a8b6a7cf94693f-LAX","cf-mitigated":"challenge","set-cookie":"private"},
    "2026-12-15T21:43:00Z"), {atUtc:"2026-12-15T21:43:00Z",host:"www.glassandthorns.art",
      path:"/a",status:403,rayId:"a6a8b6a7cf94693f-LAX",mitigated:"challenge"});
});
test("missing or malformed ray ID is not fabricated", () => {
  for (const headers of [{},{"cf-ray":"not a ray"}])
    assert.equal(responseEvidence(alias, 403, headers, "2026-12-15T21:43:00Z").rayId, null);
});
test("classification distinguishes edge, application, HTTP, transport and uncertainty", () => {
  assert.equal(categoryFor("CHALLENGE_REVIEW"), "EDGE_SECURITY_CHALLENGE");
  assert.equal(categoryFor("APPLICATION_REVIEW"), "APPLICATION_REVIEW");
  assert.equal(categoryFor("HTTP_ERROR"), "HTTP_AVAILABILITY_REVIEW");
  assert.equal(categoryFor("TLS_FAILED"), "TRANSPORT_POLICY_FAILURE");
  assert.equal(categoryFor("RESOURCE_LOAD_UNVERIFIED"), "INFRASTRUCTURE_OR_NAVIGATION_UNVERIFIED");
  assert.equal(categoryFor("PASS"), "PRODUCTION_PASS");
});
