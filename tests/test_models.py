import unittest

from awecybersearch.models import Finding, ScanReport


class FindingTests(unittest.TestCase):
    def test_rejects_unknown_severity(self):
        with self.assertRaises(ValueError):
            Finding("X-1", "urgent", "Title", "Description", "test", "evidence", "fix")

    def test_serializes_stable_fields(self):
        finding = Finding("X-1", "low", "Title", "Description", "test", "evidence", "fix")
        self.assertEqual(finding.to_dict()["id"], "X-1")
        self.assertEqual(finding.to_dict()["severity"], "low")
        self.assertIn("remediation", finding.to_dict())

    def test_report_counts_findings(self):
        finding = Finding("X-1", "high", "Title", "Description", "test", "evidence", "fix")
        report = ScanReport("scan-1", "2026-12-03T00:00:00+00:00", {}, [finding])
        data = report.to_dict()
        self.assertEqual(data["summary"]["total_findings"], 1)
        self.assertEqual(data["summary"]["by_severity"]["high"], 1)


if __name__ == "__main__":
    unittest.main()
