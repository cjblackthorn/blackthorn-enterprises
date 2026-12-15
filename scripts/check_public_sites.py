#!/usr/bin/env python3
"""Read-only HTTPS/asset verification of published Blackthorn properties.

Uses normal OS certificate verification. Never falls back to insecure HTTP/TLS.
Source tests and GitHub Actions deploy success do not replace these live checks.
"""
from __future__ import annotations

import concurrent.futures
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from site_probe import INVENTORY, TARGETS, PORTFOLIO, get_response, critical

CHECKS = [(label, url, "html", expected) for _, label, url, expected in TARGETS]
CHECKS += [(label + " HTTP redirect", "http://" + url.removeprefix("https://"), "html", expected)
           for _, label, url, expected in PORTFOLIO]
CHECKS += [(item["label"], item["url"], item["kind"], item["url"]) for item in INVENTORY["resources"]]


def probe(item):
    label, url, kind, expected = item
    result = {"site": label, "url": url, "kind": kind, "expected_url": expected}
    response = get_response(url, expected, user_agent="Blackthorn-site-audit/1.0", body_limit=100_000)
    body = response.pop("body")
    ctype = response.pop("headers").get("content-type", "").lower()
    result.update(response)
    if result["status"] != "OBSERVED":
        return result
    if not 200 <= result["http_status"] < 300:
        result.update(status="HTTP_ERROR", detail=f"HTTP {result['http_status']}")
    elif kind == "pdf" and (not body.startswith(b"%PDF") or "pdf" not in ctype):
        result.update(status="CONTENT_MISMATCH", detail=f"Expected PDF; got {ctype}")
    elif kind == "html" and b"<html" not in body.lower():
        result.update(status="CONTENT_MISMATCH", detail=f"Expected HTML; got {ctype}")
    elif kind == "sitemap" and not (b"<urlset" in body and b"<loc>" in body):
        result.update(status="CONTENT_MISMATCH", detail="Expected XML sitemap")
    else:
        result.update(status="PASS", detail=f"HTTP {result['http_status']}; type {ctype or 'unspecified'}")
    return result


def main():
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(probe, CHECKS))
    output = {"checked_at_utc": datetime.now(timezone.utc).isoformat(), "results": results}
    Path("site-health-results.json").write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    lines = [
        "## Blackthorn public-site verification (read-only)",
        "",
        "All checks use normal TLS certificate validation. A failed probe can indicate a site issue **or** a runner/network limitation; investigate before claiming an outage.",
        "",
        "| Site / resource | Result | Detail |",
        "| --- | --- | --- |"
    ]
    for entry in results:
        label = entry["site"].replace("|", "/")
        detail = entry["detail"].replace("|", "/").replace("\n", " ")[:160]
        lines.append(f'| {label} | {entry["status"]} | {detail} |')
        if entry["status"] != "PASS":
            print(f'::warning title=Public verification - {label}::{entry["status"]}: {detail}')
    lines.extend([
        "",
        "Unverified or failing entries must be triaged in the [final remediation queue](https://github.com/cjblackthorn/blackthorn-enterprises/issues/4).",
        "Tropical Plants HTTPS was repaired October 24, 2026 ([closed issue #14](https://github.com/cjblackthorn/blackthorn-tropicals/issues/14)); checks now guard against HTTP redirect and certificate regressions.",
        "This is not an interactive browser, content, security-header, or WCAG audit.",
        ""
    ])
    markdown = "\n".join(lines)
    print(markdown)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as stream:
            stream.write(markdown + "\n")
    print(f'\nChecks: {len(results)}, verified: {sum(x["status"] == "PASS" for x in results)}, needs triage: {sum(x["status"] != "PASS" for x in results)}')
    # Scheduled/dispatch runs fail on explicit transport policy findings; PRs remain observational.
    return int(os.getenv("GITHUB_EVENT_NAME") != "pull_request" and any(critical(x["status"]) for x in results))

if __name__ == "__main__":
    raise SystemExit(main())
