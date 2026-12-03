import unittest

from awecybersearch.service_inventory import parse_systemctl_services, parse_sc_services, summarize_services


class ServiceInventoryTests(unittest.TestCase):
    def test_systemctl_parser_keeps_running_service_units(self):
        output = "ssh.service loaded active running OpenBSD Secure Shell server\ncron.service loaded active running Regular background program processing daemon\n"
        self.assertEqual(
            parse_systemctl_services(output),
            [("cron.service", "running"), ("ssh.service", "running")],
        )

    def test_sc_parser_tracks_service_name_and_running_state(self):
        output = "SERVICE_NAME: EventLog\n        STATE              : 4  RUNNING\nSERVICE_NAME: Spooler\n        STATE              : 1  STOPPED\n"
        self.assertEqual(parse_sc_services(output), [("EventLog", "running"), ("Spooler", "stopped")])

    def test_summary_is_informational(self):
        finding = summarize_services([("ssh.service", "running")])
        self.assertEqual(finding.severity, "info")
        self.assertIn("1 service", finding.evidence)


if __name__ == "__main__":
    unittest.main()
