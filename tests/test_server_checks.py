import os
import tempfile
import unittest
from pathlib import Path

from awecybersearch.server_checks import check_ssh_config


class SshConfigTests(unittest.TestCase):
    def test_flags_weak_global_ssh_settings(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "sshd_config"
            config.write_text("PermitRootLogin yes\nPasswordAuthentication yes\nPermitEmptyPasswords yes\n", encoding="utf-8")
            findings = check_ssh_config(config)
            self.assertEqual({f.finding_id for f in findings}, {"SSH-ROOT-001", "SSH-PASS-001", "SSH-EMPTY-001"})
            self.assertEqual(next(f for f in findings if f.finding_id == "SSH-EMPTY-001").severity, "critical")

    def test_ignores_match_block_overrides(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "sshd_config"
            config.write_text("PermitRootLogin no\nMatch User legacy\n    PermitRootLogin yes\n", encoding="utf-8")
            findings = check_ssh_config(config)
            self.assertNotIn("SSH-ROOT-001", {f.finding_id for f in findings})

    @unittest.skipUnless(os.name == "posix", "POSIX permission bits are required")
    def test_flags_group_or_world_writable_ssh_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "sshd_config"
            config.write_text("PermitRootLogin no\\n", encoding="utf-8")
            config.chmod(0o666)
            findings = check_ssh_config(config)
            finding = next(f for f in findings if f.finding_id == "SSH-PERM-001")
            self.assertEqual(finding.severity, "medium")
            self.assertIn("group/world-writable", finding.description)

    def test_missing_config_is_reported_as_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            findings = check_ssh_config(Path(tmp) / "missing")
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].severity, "info")


if __name__ == "__main__":
    unittest.main()
