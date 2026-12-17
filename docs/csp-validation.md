# Phase 5B: report-only CSP candidate validation

**Status: diagnostic, not production authorization.** The policy definitions in
`scripts/csp_policies.json` are not applied to any public host or deploy configuration.
The inventory maps nine sites to all 16 custom hosts. Existing public browser smoke
coverage (18 targets including two GitHub Pages URLs) is unchanged. Redirecting www
hosts inherit the final document policy, not a new independent document.

## Scope and cost

Reuse the existing public repository browser QA workflow and pinned Playwright version
on standard ubuntu-latest runners; no new schedule, runner, paid service, package
dependency, report collector, uploaded PR artifacts or production credentials.
The existing workflow's trigger rules remain read-only (normal PR and scheduled
checks); no manual workflow dispatch is required. No Cloudflare changes,
DNS, email, billing, deployment or Bot Fight Mode changes.

## Tests and interpretation

- Offline Node tests verify policy inventory, strict defaults, origin allowances,
  hash generation, violation redaction and report-only HTML response headers.
- Local browser controls compare no policy, report-only and enforcement **only on
  synthetic in-memory fixtures**. Known inline hash executes; an unauthorized
  inline script executes and emits a report in report-only, is blocked in enforcement.
- All nine policy definitions get desktop/mobile synthetic tests: approved script
  and CSS origins (mocked inside Playwright), unexpected script, inline style and
  inline handler violations. No request is forwarded to the real external services.
- Glass & Thorns checks the actual public repository source on loopback: home,
  lyrics, current year and exact inline hashes. Enterprises and Tropicals retain
  existing local interactive regressions, with diagnostic report-only headers.
  These tests do not exercise Cloudflare-injected scripts.
- Local server accepts GET/HEAD only; browser rejects any other method, external
  navigation and requests. No actual forms, subscriptions, analytics requests or
  inquiries are submitted by CSP tests. Violations retain only directive, origin
  or resource category, and disposition; no query, code sample, cookies or PII.
- Policy fixture pass means the harness works; local source pass means selected
  local source functions passed. Neither means verified production compatibility.
  Review classifications remain separate from external application/edge failures.

## Site differences and outstanding work

| Site | Candidate additions / review before enforcement |
|---|---|
| Glass & Thorns | Exact source-verified SHA-256 script and style block; recheck deployed bytes, email decoder and lyrics. |
| Petals & Frames | Representative year-script hash; inventory all remaining inline scripts, inline styles and gallery-generated inline onerror; test lightbox/filter/navigation. |
| Thorns to Roses | Google Fonts CSS/font origins; externalize inline document-print handlers and verify printing. |
| Blackthorn Field Notes | Analytics script/connect, Follow.it logo and form destination; review inline preferences/styles, local search and article controls, subscription routing without submitting. |
| Corrine J. Blackthorn | Google Fonts CSS/font origins; reconcile Astro-generated script/style hashes on each build and test navigation. |
| TechNerd | Same-origin scripts/assets; review inline styles and Cloudflare email obfuscation. |
| Rootworks | Source-verified year-script hash; review styles and email obfuscation. |
| Blackthorn Enterprises | Source-verified year-script hash; dynamic Cloudflare challenge compatibility is unverified. |
| Tropicals | Same-origin form fallback; test local cart, filtering, localStorage, synthetic inquiry routing; challenge compatibility unverified. |

This is a strict diagnostic baseline. Some known inline content is deliberately
not allowed yet, so reports should be expected; do not install as enforcing CSP.
Never authorize a static nonce or reuse a dynamic challenge hash. Do not disable
or bypass bot protection. See Cloudflare's JavaScript Detections CSP guidance:
https://developers.cloudflare.com/cloudflare-challenges/challenge-types/javascript-detections/
and product CSP guidance:
https://developers.cloudflare.com/fundamentals/reference/policies-compliances/content-security-policies/

## Subsequent approval gates

1. Review normal PR CI and recorded local diagnostics; resolve failures and unknown
   browser behavior. The six remaining sites require real-source or controlled
   browser compatibility reviews beyond synthetic checks.
2. Separately authorize a Glass & Thorns-only report-only response header, with
   existing four security headers, HSTS and all other settings unchanged. Verify
   canonical/alias behavior, HTTPS, existing headers and both pages on ordinary
   browsers; compare deployed inline hashes and verify local CSP event controls.
3. Evaluate benign violations and browser functionality with zero unexplained
   first-party violations before considering other sites. No reporting endpoint
   means no centralized visitor telemetry; report-only does not block anything.
4. Only independently approved enforcement after site-specific compatibility,
   with immediate rollback to report-only or header removal if issues arise.
   Enterprises and Tropicals remain gated until genuine Cloudflare challenge
   compatibility is verified with their protection enabled.

## Local commands

```sh
node --test scripts/test_browser_inventory.cjs scripts/test_browser_local.cjs scripts/test_csp_policy.cjs
node scripts/browser_csp.cjs /path/to/glass-and-thorns-checkout
node scripts/browser_local.cjs . /path/to/blackthorn-tropicals-checkout
```

The browser commands require the same Chromium installation as existing CI.
No live CSP header has been changed.

# Phase 5E: revised candidates (December 16, 2026 PST)

This section supersedes the Phase 5B candidate differences and rollout order
above. The inventory retains all nine websites, 16 custom hostnames, and two
additional GitHub Pages entry points. Nothing here applies a production policy.

- Ten variants: nine site variants and a mutually exclusive Field Notes
  /glass-rose-collective path variant (exact directory name or descendant only).
  Neither policy grants Google Fonts access outside the intended scope.
- Exact SHA-256 locks cover the serialized candidate headers, including spaces
  and directive order. Glass retains its two previously validated inline
  block hashes; Rootworks retains its single year-script hash. Other remediated
  site policies no longer allow obsolete inline hashes.
- The existing browser workflow tests all ten variants in two viewports using
  isolated, locally fulfilled fixtures, including analytics and Follow.it
  resource mocks. No submission or remote collector. Controls deliberately
  distinguish local-only enforcement from report-only; no live enforcement.
- Existing Glass source, Enterprises and Tropicals loopback regressions remain.
  Ordinary public smoke navigation records candidate/header hash status, counts
  of unmatched executable inline blocks, sanitized CSP events and separate
  edge classification. It never inserts a policy into a live page or retains
  raw inline text in CSP evidence. Challenge responses remain unverified,
  not application failures or passes. A matching header is not proof of
  compatibility or authorization.
- Live observation covers existing smoke entry points, not every sampled path
  from the assessment. The static assessment included 81 canonical pages.
  Site-specific source CI remains essential to interaction coverage.

| Stage | Variants | Classification / prerequisite |
|---|---|---|
| 5E.0 | Glass & Thorns | Existing pilot; scheduled review Dec 18, 5:20 PM PST |
| 5E.1 | Rootworks, TechNerd | Report-only candidates, 48 hours per site |
| 5E.2 | Thorns to Roses, Petals & Frames, personal | Report-only candidates, 48 hours per site |
| 5E.3 | Field Notes, Glass Rose path | Separate scopes, 72 hours |
| 5E.4 | Enterprises, Tropicals | Edge review, 72 hours; preserve Bot Fight Mode |

Stages require separate approval, successful prior observation and rollback
readiness. Rule expressions are proposal data, not executable infrastructure.
They restrict scope to selected hosts, successful HTML responses and exclude
challenge/ACME paths. If a later approved rollout regresses, remove or disable
only its newly added report-only rule and recheck existing controls.

No schedule, job, dependency, artifact retention, billing, DNS, email,
Cloudflare or production deployment changes. No remote CSP collector means no
visitor-wide violation telemetry. The policy inventory is **not** enforcement
authorization; dynamic challenge hashes are never allowlisted.

### December 17 pilot refinement

Four live desktop/mobile report-only observations flagged the verified Cloudflare
Web Analytics script origin. Cloudflare confirmed analytics auto-install is
enabled. Allow only `https://static.cloudflareinsights.com` in Glass & Thorns
`script-src`; retain both exact inline hashes and `connect-src 'self'` for
proxied same-origin telemetry. No other policy, rule scope, HSTS, bot setting,
or production enforcement change. Validate the revised hash, HTML-only scope and
ordinary browser observations; retain the December 18 scheduled review.
