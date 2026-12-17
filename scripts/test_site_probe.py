import unittest
from email.message import Message
from urllib.request import Request
from unittest.mock import patch
from urllib.error import URLError
import ssl
from site_probe import PORTFOLIO, TARGETS, StrictRedirects, RedirectViolation, critical, get_response
from check_public_sites import CHECKS, probe
from check_security_headers import URLS


class PortfolioTests(unittest.TestCase):
    def test_inventory_coverage(self):
        self.assertEqual(len(PORTFOLIO), 16)
        self.assertEqual(len({url for _, _, url, _ in PORTFOLIO}), 16)
        self.assertEqual(len(TARGETS), 18)
        self.assertEqual(len(URLS), 18)
        self.assertEqual(len(CHECKS), 40)
        self.assertEqual(sum(url.startswith("http:") for _, url, _, _ in CHECKS), 16)
        self.assertEqual(len({s for s, *_ in TARGETS}), 18)

    def test_inherited_pages_custom_domain(self):
        target = next(t for t in TARGETS if t[0] == "glass-rose")
        self.assertEqual(target[3], "https://blackthornfieldnotes.ink/glass-rose-collective/")
        h = StrictRedirects(target[2], target[3])
        h.redirect_request(Request(target[2]), None, 301, "", Message(), target[3])
        h.verify_final(target[3])

    def test_redirect_upgrade(self):
        start = "http://www.glassandthorns.art/"
        expected = "https://glassandthorns.art/"
        h = StrictRedirects(start, expected)
        first = h.redirect_request(Request(start), None, 301, "", Message(), "https://www.glassandthorns.art/")
        h.redirect_request(first, None, 301, "", Message(), expected)
        h.verify_final(expected)
        self.assertEqual(len(h.chain), 2)

    def assert_violation(self, expected_status, start, dest):
        handler = StrictRedirects(start, "https://glassandthorns.art/")
        with self.assertRaises(RedirectViolation) as exc:
            handler.redirect_request(Request(start), None, 301, "", Message(), dest)
        self.assertEqual(exc.exception.status, expected_status)

    def test_downgrade(self):
        self.assert_violation("INSECURE_REDIRECT", "https://glassandthorns.art/", "http://glassandthorns.art/")

    def test_wrong_host(self):
        self.assert_violation("REDIRECT_MISMATCH", "https://glassandthorns.art/", "https://example.com/")

    def test_wrong_port(self):
        self.assert_violation("REDIRECT_MISMATCH", "https://glassandthorns.art/", "https://glassandthorns.art:8443/")

    def test_redirect_loop(self):
        self.assert_violation("REDIRECT_LOOP", "https://glassandthorns.art/", "https://glassandthorns.art/")

    def test_wrong_final(self):
        h = StrictRedirects("https://www.glassandthorns.art/", "https://glassandthorns.art/")
        with self.assertRaises(RedirectViolation):
            h.verify_final("https://www.glassandthorns.art/")

    def test_tls_vs_network(self):
        with patch("site_probe.build_opener") as opener:
            for error, status in [(ssl.SSLCertVerificationError("certificate expired"), "TLS_FAILED"),
                                  (OSError("DNS lookup failure"), "NETWORK_UNVERIFIED")]:
                opener.return_value.open.side_effect = URLError(error)
                self.assertEqual(get_response("https://glassandthorns.art/", "https://glassandthorns.art/",
                    user_agent="test", body_limit=1)["status"], status)
        self.assertTrue(critical("TLS_FAILED"))
        self.assertFalse(critical("NETWORK_UNVERIFIED"))

    def test_content_mismatch(self):
        with patch("check_public_sites.get_response", return_value={"status":"OBSERVED", "http_status":200,
                   "headers":{"content-type":"text/html"}, "body":b"not html", "detail":""}):
            self.assertEqual(probe(("test", "https://glassandthorns.art/", "html", "https://glassandthorns.art/"))["status"], "CONTENT_MISMATCH")


if __name__ == "__main__":
    unittest.main()
