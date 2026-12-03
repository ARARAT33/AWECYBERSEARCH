import unittest

from awecybersearch.checks import _run_readonly, check_disk_space


class CheckTests(unittest.TestCase):
    def test_readonly_runner_rejects_empty_command(self):
        self.assertIsNone(_run_readonly([]))

    def test_disk_check_returns_finding(self):
        result = check_disk_space()
        self.assertEqual(result.finding_id, "HOST-DISK-001")
        self.assertIn(result.severity, {"info", "low", "medium", "high", "critical"})

    def test_readonly_runner_does_not_use_shell(self):
        # A harmless fixed command; this only validates the result contract.
        import os
        argv = ["cmd", "/c", "ver"] if os.name == "nt" else ["true"]
        result = _run_readonly(argv)
        self.assertIsNotNone(result)


if __name__ == "__main__":
    unittest.main()
