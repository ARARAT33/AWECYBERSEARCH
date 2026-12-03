import unittest

from awecybersearch.auth_events import summarize_linux_auth_log, summarize_windows_security_events


class AuthenticationEventTests(unittest.TestCase):
    def test_linux_auth_parser_counts_categories_without_echoing_log_data(self):
        sample = "\n".join([
            "Failed password for invalid user alice from 192.0.2.1 port 22 ssh2",
            "authentication failure; user=bob rhost=192.0.2.2",
            "Accepted publickey for admin from 192.0.2.3 port 22 ssh2",
        ])
        findings = summarize_linux_auth_log(sample)
        evidence = " ".join(item.evidence for item in findings)
        self.assertIn("failed=2", evidence)
        self.assertIn("successful=1", evidence)
        self.assertNotIn("192.0.2.", evidence)
        self.assertNotIn("alice", evidence)

    def test_windows_event_parser_counts_only_event_ids(self):
        sample = "\\n".join(["Event ID: 4625"] * 10 + ["Event ID: 1102", "Event ID: 4720"])
        findings = summarize_windows_security_events(sample)
        ids = {item.finding_id for item in findings}
        self.assertIn("WIN-EVENT-CLEAR-001", ids)
        self.assertIn("WIN-EVENT-FAIL-001", ids)
        evidence = " ".join(item.evidence for item in findings)
        self.assertNotIn("4625", evidence)


if __name__ == "__main__":
    unittest.main()
