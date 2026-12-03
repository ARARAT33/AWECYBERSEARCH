import tempfile
import unittest
from pathlib import Path

from awecybersearch.server_checks import check_linux_network_sysctls


class LinuxNetworkSysctlTests(unittest.TestCase):
    def _root(self, values):
        tmp = tempfile.TemporaryDirectory()
        root = Path(tmp.name)
        for key, value in values.items():
            path = root / key
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(value, encoding="ascii")
        self.addCleanup(tmp.cleanup)
        return root

    def test_flags_ipv4_forwarding_and_accept_redirects(self):
        root = self._root({
            "net/ipv4/ip_forward": "1",
            "net/ipv4/conf/all/accept_redirects": "1",
            "net/ipv4/conf/default/accept_redirects": "0",
            "net/ipv4/conf/all/send_redirects": "0",
            "net/ipv4/conf/all/rp_filter": "1",
            "net/ipv4/tcp_syncookies": "1",
            "net/ipv4/conf/all/log_martians": "1",
            "net/ipv4/conf/all/send_redirects": "0",
            "net/ipv4/conf/all/rp_filter": "1",
            "net/ipv4/tcp_syncookies": "1",
            "net/ipv4/conf/all/log_martians": "1",
        })
        findings = check_linux_network_sysctls(root)
        self.assertEqual(
            {item.finding_id for item in findings},
            {"NET-SYSCTL-FWD-001", "NET-SYSCTL-REDIR-001"},
        )

    def test_does_not_flag_secure_zero_values(self):
        root = self._root({
            "net/ipv4/ip_forward": "0",
            "net/ipv4/conf/all/accept_redirects": "0",
            "net/ipv4/conf/default/accept_redirects": "0",
            "net/ipv4/conf/all/send_redirects": "0",
            "net/ipv4/conf/all/rp_filter": "1",
            "net/ipv4/tcp_syncookies": "1",
            "net/ipv4/conf/all/log_martians": "1",
        })
        self.assertEqual(check_linux_network_sysctls(root), [])

    def test_missing_values_are_reported_as_unknown_not_safe(self):
        root = self._root({})
        findings = check_linux_network_sysctls(root)
        self.assertTrue(findings)
        self.assertTrue(all(item.severity == "info" for item in findings))
        self.assertTrue(all("unknown" in item.title.lower() for item in findings))


if __name__ == "__main__":
    unittest.main()
