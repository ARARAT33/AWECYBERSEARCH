import json
import tempfile
import unittest
from pathlib import Path

from awecybersearch.integrity import create_baseline, verify_baseline


class IntegrityTests(unittest.TestCase):
    def test_detects_file_change_without_modifying_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "important.conf"
            baseline = root / "baseline.json"
            target.write_text("safe=true\n", encoding="utf-8")
            create_baseline([target], baseline)
            target.write_text("safe=false\n", encoding="utf-8")
            findings = verify_baseline(baseline)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].severity, "high")
            self.assertEqual(target.read_text(encoding="utf-8"), "safe=false\n")

    def test_detects_missing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "important.conf"
            baseline = root / "baseline.json"
            target.write_text("x", encoding="utf-8")
            create_baseline([target], baseline)
            target.unlink()
            self.assertEqual(verify_baseline(baseline)[0].finding_id, "FILE-INT-001")

    def test_rejects_invalid_baseline_schema(self):
        with tempfile.TemporaryDirectory() as tmp:
            baseline = Path(tmp) / "baseline.json"
            baseline.write_text(json.dumps({"schema_version": "999", "files": []}), encoding="utf-8")
            with self.assertRaises(ValueError):
                verify_baseline(baseline)

    def test_baseline_output_must_not_overwrite_monitored_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "important.conf"
            target.write_text("preserve-me", encoding="utf-8")
            with self.assertRaises(ValueError):
                create_baseline([target], target)
            self.assertEqual(target.read_text(encoding="utf-8"), "preserve-me")


if __name__ == "__main__":
    unittest.main()
