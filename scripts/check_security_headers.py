#!/usr/bin/env python3
"""Observe production response security headers across public Blackthorn sites.

Read only, normal TLS verification, no cookies/login/forms. An absent header is
an observation, not proof of vulnerability: GitHub Pages may not allow custom
response headers, and security policy depends on the app's actual threat model.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
import json
import os

from site_probe import TARGETS, get_response, critical

URLS = [(label, url, expected) for _, label, url, expected in TARGETS]

HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "x-frame-options",
    "cross-origin-opener-policy",
    "cache-control",
    "content-type",
]

def probe(item):
    name, url, expected = item
    response = get_response(url, expected, user_agent="Blackthorn-header-audit/1.0", body_limit=1)
    response.pop("body")
    headers = response.pop("headers")
    out = {"site": name, "url": url, "expected_url": expected, **response,
           "observed_headers": {k: headers.get(k) for k in HEADERS}, "notes": []}
    if out["status"] != "OBSERVED":
        out["notes"].append(out["detail"])
        return out
    if not 200 <= out["http_status"] < 300:
        out["status"] = "HTTP_ERROR"
        return out
    for header in ("strict-transport-security", "content-security-policy", "x-content-type-options", "referrer-policy"):
        if not headers.get(header):
            out["notes"].append(header + " not observed")
    if not (headers.get("x-frame-options") or "frame-ancestors" in headers.get("content-security-policy", "").lower()):
        out["notes"].append("Framing restriction not observed")
    return out


def main():
    with ThreadPoolExecutor(max_workers=5) as pool:
        results=list(pool.map(probe, URLS))
    Path("header-audit-results.json").write_text(
        json.dumps({"checked_at_utc":datetime.now(timezone.utc).isoformat(),
                    "results":results}, indent=2)+"\n", encoding="utf-8")
    rows=["## Public website security-header baseline", "",
          "Read-only response observation with strict TLS. Table values describe the final HTTPS response; redirect response headers are retained in the JSON chain. **Missing headers do not automatically mean a security vulnerability.** Some GitHub Pages/custom-domain deployments cannot set arbitrary HTTP headers; any remediation must respect the actual hosting platform and business functionality.",
          "", "| Site | Connection | HSTS | CSP | nosniff | Referrer | Frame restriction |",
          "| --- | --- | --- | --- | --- | --- | --- |"]
    for r in results:
        h=r["observed_headers"]
        if r["status"]!="OBSERVED":
            cells=[r["site"],r["status"]]+["unverified"]*5
        else:
            cells=[r["site"],"Verified HTTPS",
                   "yes" if h.get("strict-transport-security") else "no",
                   "yes" if h.get("content-security-policy") else "no",
                   "yes" if h.get("x-content-type-options") else "no",
                   "yes" if h.get("referrer-policy") else "no",
                   "yes" if h.get("x-frame-options") or
                     "frame-ancestors" in (h.get("content-security-policy") or "").lower() else "no"]
        rows.append("| "+" | ".join(c.replace("|","/") for c in cells)+" |")
    rows.extend(["", "Do not recommend a CSP, HSTS change or proxy migration until deployed hosting, third-party scripts/forms, and redirect behavior have been reviewed. Full JSON with header values is retained in this workflow's artifact for triage.",
                 "", f"Verified observations: {sum(r['status']=='OBSERVED' for r in results)}/{len(results)}.",
                 "Issues requiring remediation belong in [final queue #4](https://github.com/cjblackthorn/blackthorn-enterprises/issues/4)."])
    md="\n".join(rows)
    print(md)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"],"a",encoding="utf-8") as fp:fp.write(md+"\n")
    return int(os.getenv("GITHUB_EVENT_NAME") != "pull_request" and any(critical(x["status"]) for x in results))

if __name__=="__main__":raise SystemExit(main())
