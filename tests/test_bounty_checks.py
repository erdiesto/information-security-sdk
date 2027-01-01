import unittest
from unittest.mock import patch, MagicMock
from information_security_sdk.bounty_checks import validate_scope, run_bounty_checks, check_headers, public_address


def scope():
    return {"program": "Example", "policy_url": "https://example.com/brief",
            "allowed_checks": ["public-security-headers"], "in_scope_hosts": ["example.com"],
            "paths": [{"host": "example.com", "path": "/"}]}


class BountyTests(unittest.TestCase):
    def test_scope_and_confirmation(self):
        self.assertEqual(validate_scope(scope()), [("example.com", "/")])
        with patch("information_security_sdk.bounty_checks.public_address") as dns:
            with self.assertRaises(ValueError):
                run_bounty_checks(scope())
            dns.assert_not_called()

    def test_out_of_scope_and_paths(self):
        for host, path in [("other.com", "/"), ("example.com", "//other.com"),
                           ("example.com", "/../private"), ("example.com", "/?x=1")]:
            s = scope()
            s["paths"] = [{"host": host, "path": path}]
            with self.assertRaises(ValueError):
                validate_scope(s)
        s = scope()
        s["in_scope_hosts"] = ["*.example.com"]
        with self.assertRaises(ValueError):
            validate_scope(s)

    def test_interval_limits(self):
        for interval in (0, -1, float("inf"), 61, True):
            s = scope()
            s["interval_seconds"] = interval
            with self.assertRaises(ValueError):
                validate_scope(s)
        s = scope()
        s["interval_seconds"] = 5
        self.assertEqual(validate_scope(s), [("example.com", "/")])

    def test_private_dns_rejected(self):
        with patch("information_security_sdk.bounty_checks.socket.getaddrinfo",
                   return_value=[(2, 1, 6, "", ("127.0.0.1", 443))]):
            with self.assertRaises(ValueError):
                public_address("example.com")

    def test_headers_and_redirect_no_follow(self):
        headers = {"Content-Type": "text/html", "Strict-Transport-Security": "max-age=31536000",
                   "X-Content-Type-Options": "nosniff", "Content-Security-Policy": "frame-ancestors 'none'"}
        self.assertTrue(check_headers(200, headers)["hsts_enabled"])
        with patch("information_security_sdk.bounty_checks.public_address", return_value="8.8.8.8"), \
             patch("information_security_sdk.bounty_checks.PinnedHTTPSConnection") as conn:
            response = MagicMock(status=302, headers=headers)
            conn.return_value.getresponse.return_value = response
            result = run_bounty_checks(scope(), confirmed=True)
            self.assertTrue(result["results"][0]["redirect_not_followed"])
            conn.return_value.request.assert_called_once()
            conn.return_value.close.assert_called_once()
