import unittest

from awecybersearch.cli import build_parser


class CliTests(unittest.TestCase):
    def test_check_command_parses(self):
        self.assertEqual(build_parser().parse_args(["check"]).command, "check")

    def test_controller_defaults_to_local_fleet_database_and_port(self):
        args=build_parser().parse_args(["controller"])
        self.assertEqual(args.database,"awecyber-fleet.db")
        self.assertEqual(args.port,8766)

    def test_rules_evaluate_requires_pack_and_events(self):
        args=build_parser().parse_args(["rules-evaluate","--pack","pack.json","--events","events.json"])
        self.assertEqual(args.key_env,"AWECYBER_RULE_SIGNING_KEY_HEX")
        self.assertEqual(args.command,"rules-evaluate")

    def test_serve_defaults_to_loopback(self):
        args = build_parser().parse_args(["serve"])
        self.assertEqual(args.host, "127.0.0.1")
        self.assertEqual(args.port, 8765)


if __name__ == "__main__":
    unittest.main()
