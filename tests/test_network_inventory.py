import unittest

from awecybersearch.network_inventory import (
    Listener,
    parse_linux_proc_net,
    parse_windows_netstat,
    summarize_listeners,
)


class NetworkInventoryTests(unittest.TestCase):
    def test_linux_tcp_parser_finds_loopback_and_wildcard(self):
        sample = """  sl  local_address rem_address   st
   0: 0100007F:1F90 00000000:0000 0A
   1: 00000000:0050 00000000:0000 0A
   2: 0100007F:0035 00000000:0000 01
"""
        listeners = parse_linux_proc_net(sample, "tcp")
        self.assertEqual(listeners, [
            Listener("0.0.0.0", 80, "tcp"),
            Listener("127.0.0.1", 8080, "tcp"),
        ])

    def test_linux_tcp6_parser_decodes_wildcard(self):
        sample = """  sl  local_address rem_address   st
   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A
"""
        self.assertEqual(parse_linux_proc_net(sample, "tcp6"), [Listener("::", 443, "tcp6")])

    def test_windows_netstat_parser_keeps_only_listening_tcp(self):
        sample = """  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       900
  TCP    127.0.0.1:8765         0.0.0.0:0              LISTENING       123
  TCP    10.0.0.5:445           10.0.0.9:50000         ESTABLISHED     4
"""
        self.assertEqual(parse_windows_netstat(sample), [
            Listener("0.0.0.0", 135, "tcp"),
            Listener("127.0.0.1", 8765, "tcp"),
        ])

    def test_summary_marks_wildcard_binding_without_claiming_exploitability(self):
        result = summarize_listeners([
            Listener("0.0.0.0", 443, "tcp"),
            Listener("127.0.0.1", 8765, "tcp"),
        ])
        self.assertEqual(result.finding_id, "HOST-NET-001")
        self.assertIn("0.0.0.0:443", result.evidence)
        self.assertIn("network reachability", result.description.lower())

    def test_empty_listener_list_is_informational(self):
        result = summarize_listeners([])
        self.assertEqual(result.severity, "info")
        self.assertIn("No TCP listeners", result.evidence)


if __name__ == "__main__":
    unittest.main()
