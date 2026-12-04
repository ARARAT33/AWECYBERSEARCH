import json
import tempfile
import unittest
from pathlib import Path

from awecybersearch.deployment import (
    DeploymentConfigError, default_config, load_config, validate_config, write_config,
)


class DeploymentConfigTests(unittest.TestCase):
    def test_default_is_local_and_private(self):
        config = default_config()
        self.assertEqual(config["mode"], "local")
        self.assertIsNone(config["controller_url"])
        self.assertFalse(config["telemetry"])
        self.assertFalse(config["external_ai"])

    def test_local_mode_rejects_remote_endpoint(self):
        config = default_config()
        config["controller_url"] = "https://example.org"
        with self.assertRaises(DeploymentConfigError):
            validate_config(config)

    def test_remote_modes_require_owner_selected_https_endpoint(self):
        config = default_config()
        config.update(mode="self_hosted", controller_url="https://security.example.org")
        self.assertEqual(validate_config(config)["mode"], "self_hosted")
        config["mode"] = "user_managed_cloud"
        self.assertEqual(validate_config(config)["mode"], "user_managed_cloud")
        config["controller_url"] = "http://security.example.org"
        with self.assertRaises(DeploymentConfigError):
            validate_config(config)

    def test_rejects_unknown_fields_and_invalid_sync_interval(self):
        config = default_config()
        config["vendor"] = "default-cloud"
        with self.assertRaises(DeploymentConfigError):
            validate_config(config)
        config = default_config()
        config["sync_interval_seconds"] = 2
        with self.assertRaises(DeploymentConfigError):
            validate_config(config)

    def test_atomic_config_round_trip(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "awecyber.json"
            write_config(path)
            self.assertEqual(load_config(path), default_config())


if __name__ == "__main__":
    unittest.main()
