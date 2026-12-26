import contextlib
import io
import json
import unittest
from pathlib import Path

from web_header_audit.audit import audit_headers
from web_header_audit.cli import main

GOOD = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'; object-src 'none'; "
                               "base-uri 'self'; frame-ancestors 'self'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}
GOOD_COOKIE = ["session=abc; Path=/; Secure; HttpOnly; SameSite=Lax"]


def finding(result, check):
    return next(f for f in result.findings if f.check == check)


class AuditTests(unittest.TestCase):
    def test_perfect_score(self):
        r = audit_headers(GOOD, url="https://example.com/", cookies=GOOD_COOKIE)
        self.assertEqual((r.score, r.grade), (100, "A"))
        self.assertTrue(all(f.status == "pass" for f in r.findings))

    def test_missing_everything_scores_low(self):
        r = audit_headers({}, url="https://example.com/", cookies=[])
        self.assertLess(r.score, 40)
        self.assertEqual(finding(r, "csp").status, "fail")

    def test_http_cannot_pass_hsts(self):
        r = audit_headers(GOOD, url="http://example.com/", cookies=GOOD_COOKIE)
        self.assertEqual(finding(r, "hsts").status, "fail")

    def test_csp_unsafe_inline_penalized(self):
        headers = dict(GOOD, **{"Content-Security-Policy":
                                "default-src 'self'; script-src 'unsafe-inline' 'unsafe-eval'"})
        f = finding(audit_headers(headers, url="https://example.com/"), "csp")
        self.assertEqual(f.status, "warn")
        self.assertLess(f.points, f.max_points)

    def test_frame_protection_via_xfo(self):
        headers = {k: v for k, v in GOOD.items() if k != "Content-Security-Policy"}
        headers["X-Frame-Options"] = "SAMEORIGIN"
        f = finding(audit_headers(headers, url="https://example.com/"), "frame-protection")
        self.assertEqual(f.status, "pass")

    def test_cookie_flags(self):
        r = audit_headers(GOOD, url="https://example.com/",
                          cookies=["session=abc; Path=/"])
        f = finding(r, "cookies")
        self.assertEqual(f.points, 0)
        self.assertIn("secure", f.detail)

    def test_case_insensitive_and_json(self):
        r = audit_headers({"x-content-type-options": "nosniff"},
                          url="https://example.com/")
        self.assertEqual(finding(r, "x-content-type-options").status, "pass")
        json.dumps(r.to_dict())


class CliTests(unittest.TestCase):
    def test_offline_headers_file(self):
        path = str(Path(__file__).parents[1] / "examples" / "headers.json")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main(["--headers-file", path, "--json", "--fail-under", "90"])
        self.assertEqual(rc, 1)  # example is intentionally imperfect
        data = json.loads(buf.getvalue())
        self.assertIn("findings", data)
        self.assertLess(data["score"], 90)


if __name__ == "__main__":
    unittest.main()
