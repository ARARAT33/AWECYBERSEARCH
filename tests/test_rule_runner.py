import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from awecybersearch.rule_runner import RuleEvaluationError, evaluate_event_batch, evaluate_event_files
from awecybersearch.rules import create_signed_rule_pack


class RuleRunnerTests(unittest.TestCase):
    def setUp(self):
        self.key = b"offline-rule-runner-signing-key-32-bytes"
        rule = {
            "rule_id": "PROC-TEST-01", "name": "Flagged process marker", "source": "process",
            "match": "all", "conditions": [{"field": "name", "operator": "eq", "value": "suspicious-demo"}],
            "severity": "high", "category": "endpoint", "description": "A configured process marker matched.",
            "remediation": "Review the process and its origin before taking action."
        }
        pack = {
            "schema_version": "1.0", "pack_id": "local-test-pack", "version": 1,
            "expires_at": (datetime.now(timezone.utc) + timedelta(days=2)).isoformat(), "rules": [rule]
        }
        self.envelope = create_signed_rule_pack(pack, self.key)

    def test_evaluates_only_matching_events_and_redacts_raw_records(self):
        result = evaluate_event_batch(self.envelope, self.key, [
            {"source": "process", "record": {"name": "suspicious-demo", "pid": 123}},
            {"source": "process", "record": {"name": "browser", "pid": 456}},
        ])
        self.assertEqual(result["events_evaluated"], 2)
        self.assertEqual(result["findings_count"], 1)
        self.assertNotIn("suspicious-demo", json.dumps(result))
        self.assertNotIn('"pid"', json.dumps(result))

    def test_rejects_tampered_or_malformed_batches(self):
        changed = dict(self.envelope)
        changed["signature"] = "0" * 64
        with self.assertRaises(RuleEvaluationError):
            evaluate_event_batch(changed, self.key, [])
        with self.assertRaises(RuleEvaluationError):
            evaluate_event_batch(self.envelope, self.key, [{"source": "process", "record": {}, "extra": True}])

    def test_rejects_oversized_event_count(self):
        with self.assertRaises(RuleEvaluationError):
            evaluate_event_batch(self.envelope, self.key, [{}] * 10001)

    def test_file_evaluation(self):
        with tempfile.TemporaryDirectory() as directory:
            pack = Path(directory) / "pack.json"
            events = Path(directory) / "events.json"
            pack.write_text(json.dumps(self.envelope), encoding="utf-8")
            events.write_text(json.dumps([{"source": "process", "record": {"name": "suspicious-demo"}}]), encoding="utf-8")
            result = evaluate_event_files(pack, events, self.key)
            self.assertEqual(result["findings_count"], 1)


if __name__ == "__main__":
    unittest.main()
