import unittest

from awecybersearch.windows_checks import parse_reg_dword, findings_from_remote_access_values


class WindowsRemoteAccessTests(unittest.TestCase):
    def test_registry_dword_parser(self):
        self.assertEqual(parse_reg_dword("    fDenyTSConnections    REG_DWORD    0x0"), 0)
        self.assertEqual(parse_reg_dword("    SMB1    REG_DWORD    0x1"), 1)
        self.assertIsNone(parse_reg_dword("value not found"))

    def test_flags_rdp_enabled_and_nla_disabled(self):
        findings = findings_from_remote_access_values(rdp_deny=0, nla=0, smb1=0)
        ids = {item.finding_id for item in findings}
        self.assertIn("WIN-RDP-001", ids)
        self.assertIn("WIN-RDP-NLA-001", ids)
        self.assertNotIn("WIN-SMB1-001", ids)

    def test_flags_smb1_enabled_and_does_not_assume_unknown_safe(self):
        findings = findings_from_remote_access_values(rdp_deny=1, nla=None, smb1=1)
        ids = {item.finding_id for item in findings}
        self.assertIn("WIN-SMB1-001", ids)
        self.assertTrue(any(item.finding_id == "WIN-RDP-NLA-UNKNOWN" for item in findings))


if __name__ == "__main__":
    unittest.main()
