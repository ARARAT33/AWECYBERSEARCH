import unittest

from awecybersearch.cli import build_parser


class CliTests(unittest.TestCase):
    def test_check_command_parses(self):
        self.assertEqual(build_parser().parse_args(["check"]).command, "check")

    def test_controller_defaults_to_local_fleet_database_and_port(self):
        args=build_parser().parse_args(["controller"])
        self.assertEqual(args.database,"awecyber-fleet.db")
        self.assertEqual(args.port,8766)

    def test_serve_defaults_to_loopback(self):
        args = build_parser().parse_args(["serve"])
        self.assertEqual(args.host, "127.0.0.1")
        self.assertEqual(args.port, 8765)


if __name__ == "__main__":
    unittest.main()
