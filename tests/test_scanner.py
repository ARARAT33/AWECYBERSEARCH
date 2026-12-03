import unittest

from awecybersearch.scanner import run_scan


class ScannerTests(unittest.TestCase):
    def test_scan_has_host_and_findings(self):
        report = run_scan()
        self.assertTrue(report.scan_id)
        self.assertIn("os_name", report.host)
        self.assertIsInstance(report.findings, list)


if __name__ == "__main__":
    unittest.main()
