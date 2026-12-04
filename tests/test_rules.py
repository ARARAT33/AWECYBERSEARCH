import unittest
from datetime import datetime, timedelta, timezone
from awecybersearch.rules import RuleError, validate_rule_pack, create_signed_rule_pack, verify_signed_rule_pack, RuleEngine


class RuleEngineTests(unittest.TestCase):
    def setUp(self):
        self.key=b"owner-rule-signing-key-with-32-bytes-min"
        self.rule={"rule_id":"AUTH-FAILED-01","name":"Repeated failed logins","source":"auth_event","match":"all",
          "conditions":[{"field":"failed_count","operator":"gte","value":10}],
          "severity":"medium","category":"identity","description":"Repeated failed logins observed",
          "remediation":"Review authentication events and restrict exposed access."}
        self.pack={"schema_version":"1.0","pack_id":"company-baseline","version":1,
          "expires_at":(datetime.now(timezone.utc)+timedelta(days=5)).isoformat(),"rules":[self.rule]}
    def test_rule_evaluation_creates_finding(self):
        findings=RuleEngine([self.rule]).evaluate("auth_event",{"failed_count":12})
        self.assertEqual(len(findings),1)
        self.assertEqual(findings[0].finding_id,"AUTH-FAILED-01")
    def test_rule_does_not_match_below_threshold(self):
        self.assertEqual(RuleEngine([self.rule]).evaluate("auth_event",{"failed_count":3}),[])
    def test_wrong_source_does_not_match(self):
        self.assertEqual(RuleEngine([self.rule]).evaluate("process",{"failed_count":12}),[])
    def test_rule_pack_signature_detects_tampering(self):
        envelope=create_signed_rule_pack(self.pack,self.key)
        self.assertEqual(verify_signed_rule_pack(envelope,self.key)["pack_id"],"company-baseline")
        envelope["pack"]["rules"][0]["severity"]="critical"
        with self.assertRaises(RuleError): verify_signed_rule_pack(envelope,self.key)
    def test_executable_rule_content_is_rejected(self):
        invalid=dict(self.rule);invalid["command"]="arbitrary"
        with self.assertRaises(RuleError): validate_rule_pack({**self.pack,"rules":[invalid]})
    def test_malformed_non_string_operators_and_sources_are_rejected_cleanly(self):
        invalid=dict(self.rule);invalid["source"]=["auth_event"]
        with self.assertRaises(RuleError): validate_rule_pack({**self.pack,"rules":[invalid]})
        invalid=dict(self.rule);invalid["conditions"]=[{"field":"count","operator":["gte"],"value":10}]
        with self.assertRaises(RuleError): validate_rule_pack({**self.pack,"rules":[invalid]})

    def test_operator_value_types_are_validated(self):
        invalid=dict(self.rule)
        invalid["conditions"]=[{"field":"count","operator":"gt","value":"many"}]
        with self.assertRaises(RuleError): validate_rule_pack({**self.pack,"rules":[invalid]})

    def test_untrusted_regex_operator_is_rejected(self):
        invalid=dict(self.rule);invalid["conditions"]=[{"field":"message","operator":"regex","value":".*"}]
        with self.assertRaises(RuleError): validate_rule_pack({**self.pack,"rules":[invalid]})


if __name__=="__main__": unittest.main()
