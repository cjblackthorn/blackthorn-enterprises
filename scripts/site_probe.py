"""Shared read-only portfolio inventory and strict, bounded redirect handling."""
import json
import ssl
from pathlib import Path
from urllib.parse import urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

INVENTORY = json.loads(Path(__file__).with_name("site_inventory.json").read_text())
TARGETS = [
    (site["slug"] + (f"-alias-{i}" if i else ""), site["label"] + (f" ({urlsplit(url).hostname})" if i else ""), url, site.get("canonical", site["url"]))
    for site in INVENTORY["sites"]
    for i, url in enumerate([site["url"], *site["aliases"]])
]
PORTFOLIO = [target for target in TARGETS if urlsplit(target[2]).hostname != "cjblackthorn.github.io"]


class RedirectViolation(Exception):
    def __init__(self, status, detail):
        super().__init__(detail)
        self.status = status


def canonical_key(url):
    p = urlsplit(url)
    return p.scheme, p.netloc.lower(), p.path or "/", p.query


class StrictRedirects(HTTPRedirectHandler):
    max_redirections = 8

    def __init__(self, start, expected):
        self.chain = []
        self.seen = {canonical_key(start)}
        self.allowed_hosts = {urlsplit(start).hostname, urlsplit(expected).hostname}
        # An HTTP www alias may first redirect to its own HTTPS URL, then canonical.
        self.expected = expected

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        newurl = urljoin(req.full_url, newurl)
        self.chain.append({"from": req.full_url, "status": code, "to": newurl,
                           "security_headers": {k: headers.get(k) for k in (
                               "strict-transport-security", "content-security-policy", "x-content-type-options",
                               "referrer-policy", "permissions-policy", "x-frame-options", "cross-origin-opener-policy")}})
        p = urlsplit(newurl)
        if p.scheme != "https":
            raise RedirectViolation("INSECURE_REDIRECT", f"Non-HTTPS redirect: {newurl}")
        try:
            port = p.port
        except ValueError:
            raise RedirectViolation("REDIRECT_MISMATCH", f"Invalid redirect port: {newurl}") from None
        if p.hostname not in self.allowed_hosts or p.username or p.password or port not in (None, 443):
            raise RedirectViolation("REDIRECT_MISMATCH", f"Unexpected redirect destination: {newurl}")
        key = canonical_key(newurl)
        if key in self.seen or len(self.chain) > self.max_redirections:
            raise RedirectViolation("REDIRECT_LOOP", f"Repeated URL or redirect limit: {newurl}")
        self.seen.add(key)
        return super().redirect_request(req, fp, code, msg, headers, newurl)

    def verify_final(self, actual):
        if canonical_key(actual) != canonical_key(self.expected):
            raise RedirectViolation("REDIRECT_MISMATCH", f"Expected {self.expected}; got {actual}")


def get_response(url, expected, *, user_agent, body_limit):
    """GET only, default certificate trust; never send a request to an unexpected redirect host."""
    redirect = StrictRedirects(url, expected)
    result = {"http_status": None, "final_url": None, "redirect_chain": redirect.chain, "headers": {}, "body": b""}
    try:
        request = Request(url, headers={"User-Agent": user_agent, "Accept": "*/*"})
        with build_opener(redirect).open(request, timeout=12) as response:
            result.update(http_status=response.status, final_url=response.geturl(),
                          headers={k.lower(): v for k, v in response.headers.items()})
            redirect.verify_final(response.geturl())
            result["body"] = response.read(body_limit)
        result.update(status="OBSERVED", detail="")
    except RedirectViolation as exc:
        result.update(status=exc.status, detail=str(exc))
    except Exception as exc:
        from urllib.error import HTTPError, URLError
        if isinstance(exc, HTTPError):
            result.update(status="HTTP_ERROR", http_status=exc.code, final_url=exc.geturl(), detail=f"HTTP {exc.code}")
        elif isinstance(exc, (URLError, TimeoutError, OSError)):
            reason = getattr(exc, "reason", exc)
            result.update(status="TLS_FAILED" if isinstance(reason, ssl.SSLError) or "certificate" in str(reason).lower()
                          else "NETWORK_UNVERIFIED", detail=str(reason)[:350])
        else:
            raise
    return result


def critical(status):
    """Network/HTTP observations need triage; confirmed transport policy violations are critical."""
    return status in {"TLS_FAILED", "INSECURE_REDIRECT", "REDIRECT_MISMATCH", "REDIRECT_LOOP"}
