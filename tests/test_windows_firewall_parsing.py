import unittest

from awecybersearch.checks import _windows_firewall_is_enabled


class WindowsFirewallParsingTests(unittest.TestCase):
    def test_any_disabled_profile_wins_over_enabled_profiles(self):
        output = "Domain Profile: State ON\nPrivate Profile: State OFF\nPublic Profile: State ON"
        self.assertFalse(_windows_firewall_is_enabled(output))

    def test_all_three_enabled_profiles_are_recognized(self):
        output = "Domain Profile: State ON\nPrivate Profile: State ON\nPublic Profile: State ON"
        self.assertTrue(_windows_firewall_is_enabled(output))

    def test_incomplete_profile_output_stays_unknown(self):
        output = "Domain Profile: State ON\nPrivate Profile: State ON"
        self.assertIsNone(_windows_firewall_is_enabled(output))

    def test_unknown_output_stays_unknown(self):
        self.assertIsNone(_windows_firewall_is_enabled("Access is denied"))


if __name__ == "__main__":
    unittest.main()
