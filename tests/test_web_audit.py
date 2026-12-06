import unittest
from unittest.mock import patch
from awecybersearch.web_audit import WebAuditError, audit_https_headers

class WebAuditTests(unittest.TestCase):
    def test_requires_explicit_allowlist(self):
        with self.assertRaises(WebAuditError):
            audit_https_headers("https://example.org", [])
    def test_rejects_http_and_embedded_credentials(self):
        with self.assertRaises(WebAuditError):
            audit_https_headers("http://example.org", ["example.org"])
        with self.assertRaises(WebAuditError):
            audit_https_headers("https://user:pass@example.org", ["example.org"])
    def test_timeout_is_bounded(self):
        with self.assertRaises(WebAuditError):
            audit_https_headers("https://example.org", ["example.org"], timeout=60)
    def test_reports_only_header_findings(self):
        class Response:
            status = 200
            headers = {"Strict-Transport-Security": "max-age=31536000", "Content-Security-Policy": "default-src 'self'"}
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self, size): return b""
        with patch("awecybersearch.web_audit.build_opener") as opener:
            opener.return_value.open.return_value = Response()
            report = audit_https_headers("https://example.org/", ["example.org"])
        self.assertTrue(report["tls_verified"])
        self.assertFalse(report["response_body_saved"])
        self.assertEqual(report["summary"]["missing_headers"], 3)

if __name__ == "__main__":
    unittest.main()
