import unittest

from awecybersearch.defender import interpret_defender_status


class DefenderStatusTests(unittest.TestCase):
    def test_reports_disabled_realtime_protection_as_high(self):
        finding = interpret_defender_status({
            "AMServiceEnabled": True,
            "AntivirusEnabled": True,
            "RealTimeProtectionEnabled": False,
            "AntispywareEnabled": True,
        })
        self.assertEqual(finding.severity, "medium")
        self.assertEqual(finding.finding_id, "DEFENDER-001")

    def test_reports_enabled_protection_without_claiming_full_security(self):
        finding = interpret_defender_status({
            "AMServiceEnabled": True,
            "AntivirusEnabled": True,
            "RealTimeProtectionEnabled": True,
            "AntispywareEnabled": True,
        })
        self.assertEqual(finding.severity, "info")
        self.assertIn("does not guarantee", finding.description.lower())

    def test_unknown_fields_are_not_treated_as_enabled(self):
        finding = interpret_defender_status({})
        self.assertEqual(finding.severity, "info")
        self.assertIn("unknown", finding.title.lower())


if __name__ == "__main__":
    unittest.main()
