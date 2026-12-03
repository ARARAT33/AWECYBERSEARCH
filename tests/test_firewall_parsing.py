import unittest

from awecybersearch.checks import _linux_firewall_is_active


class LinuxFirewallParsingTests(unittest.TestCase):
    def test_ufw_inactive_is_not_misread_as_active(self):
        self.assertFalse(_linux_firewall_is_active("Status: inactive"))

    def test_ufw_active_is_recognized(self):
        self.assertTrue(_linux_firewall_is_active("Status: active"))

    def test_firewalld_running_is_recognized(self):
        self.assertTrue(_linux_firewall_is_active("running"))

    def test_unknown_output_stays_unknown(self):
        self.assertIsNone(_linux_firewall_is_active("permission denied"))


if __name__ == "__main__":
    unittest.main()
