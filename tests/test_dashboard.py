import unittest

from awecybersearch.dashboard import create_server


class DashboardTests(unittest.TestCase):
    def test_rejects_non_loopback_bind(self):
        with self.assertRaises(ValueError):
            create_server("0.0.0.0", 8765)

    def test_allows_ephemeral_loopback_port(self):
        server = create_server("127.0.0.1", 0)
        try:
            self.assertEqual(server.server_address[0], "127.0.0.1")
            self.assertGreater(server.server_port, 0)
        finally:
            server.server_close()


if __name__ == "__main__":
    unittest.main()
