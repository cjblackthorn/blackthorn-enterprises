# Verified Cloudflare Web Analytics false positive

Privately investigated December 16, 2026 (PST). Gitleaks v8.30.1 detected the same browser-facing Cloudflare Web Analytics site identifier in the current Field Notes tree and twice in its historical commits. The pending CSP draft had the same finding and no additional matches under the configured signatures. Cloudflare documents the browser-embedded site token: https://developers.cloudflare.com/web-analytics/faq/ and https://developers.cloudflare.com/api/rum/site-info/methods/create/.

This is a telemetry site identifier, not a management API credential. No credential rotation or history rewrite was indicated. This limited scan is not proof that all secrets are absent.

## Narrow exception
The default scanner configuration, built-in rules, report redaction and full-history checkout remain unchanged. The classifier uses the repository, exact generic-api-key rule, SHA-256 of the normalized file identity, exact single-line source span digest, and the analytics attribute context. Historical source is retrieved from the finding's exact commit. No raw match, value, source location, report, or scanner log is published. Missing/malformed evidence fails closed; all other findings block the job. No blanket rule/file exclusion.

Unit tests cover different rules, repositories, files, spans and modified values, invalid evidence, historical source verification, and mixed findings. Private end-to-end scans with synthetic unrelated credentials in both the known file and another file confirmed that both were still detected and blocked in current-tree and historical mode.

Any change in scanner version, identifier, source format, or classification requires revalidation; do not expand the exception as a shortcut. This document concerns only the verified false positive, not future credential findings.
