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
