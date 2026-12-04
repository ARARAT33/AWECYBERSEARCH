import unittest
from datetime import datetime, timedelta, timezone
from awecybersearch.policy import PolicyError, create_signed_policy, verify_signed_policy, validate_policy, save_policy_cache, load_policy_cache

class PolicyTests(unittest.TestCase):
    def setUp(self):
        now=datetime.now(timezone.utc)
        self.key=b"per-agent-secret-that-is-at-least-32-bytes"
        self.policy={"schema_version":"1.0","policy_id":"baseline-prod","version":1,
          "issued_at":now.isoformat(),"expires_at":(now+timedelta(days=2)).isoformat(),
          "selector":{"device_ids":["device-001"],"groups":["workstations"],"platforms":["windows","linux"]},
          "scope":{"domains":["example.org"],"cidrs":["10.20.0.0/16"],"database_ids":["db-prod-01"],"cloud_account_ids":[],"office_tenant_ids":[]},
          "modules":{"host_audit":True,"file_integrity":True,"web_audit":False,"database_audit":True,"cloud_audit":False,"office_audit":False,"identity_audit":False,"network_audit":True},
          "controls":{"scan_interval_seconds":3600,"offline_grace_seconds":604800,"max_targets_per_scan":100},
          "approvals":{"remediation_required":True,"remote_admin_required":True,"policy_change_requires_owner":True}}
    def test_sign_verify(self):
        self.assertEqual(verify_signed_policy(create_signed_policy(self.policy,self.key),self.key)["policy_id"],"baseline-prod")
    def test_tampering_fails(self):
        e=create_signed_policy(self.policy,self.key);e["policy"]["scope"]["domains"]=["attacker.invalid"]
        with self.assertRaises(PolicyError): verify_signed_policy(e,self.key)
    def test_expired_policy_rejected_online(self):
        envelope=create_signed_policy(self.policy,self.key)
        future=datetime.now(timezone.utc)+timedelta(days=3)
        with self.assertRaises(PolicyError): verify_signed_policy(envelope,self.key,now=future)

    def test_offline_grace_allows_last_signed_policy_temporarily(self):
        envelope=create_signed_policy(self.policy,self.key)
        within_grace=datetime.now(timezone.utc)+timedelta(days=2, hours=12)
        beyond_grace=datetime.now(timezone.utc)+timedelta(days=10)
        self.assertEqual(verify_signed_policy(envelope,self.key,now=within_grace,allow_expired_grace=True)["version"],1)
        with self.assertRaises(PolicyError):
            verify_signed_policy(envelope,self.key,now=beyond_grace,allow_expired_grace=True)
    def test_unknown_fields_rejected(self):
        p=dict(self.policy);p["extra"]="not-allowed"
        with self.assertRaises(PolicyError): validate_policy(p)
    def test_policy_can_carry_signed_custom_detection_rules(self):
        rule={"rule_id":"AUTH-FAILED-01","name":"Repeated failed logins","source":"auth_event","match":"all",
          "conditions":[{"field":"failed_count","operator":"gte","value":10}],
          "severity":"medium","category":"identity","description":"Repeated failed logins observed",
          "remediation":"Review authentication events."}
        policy=dict(self.policy);policy["rules"]=[rule]
        signed=create_signed_policy(policy,self.key)
        verified=verify_signed_policy(signed,self.key)
        from awecybersearch.rules import RuleEngine
        self.assertEqual(len(RuleEngine.from_policy(verified).evaluate("auth_event",{"failed_count":12})),1)

    def test_unbounded_scope_rejected(self):
        p=dict(self.policy);p["scope"]={"domains":["*"],"cidrs":["0.0.0.0/0"],"database_ids":[]}
        with self.assertRaises(PolicyError): validate_policy(p)
    def test_cached_policy_verified(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/"policy.json";save_policy_cache(create_signed_policy(self.policy,self.key),f)
            self.assertEqual(load_policy_cache(f,self.key)["version"],1)
if __name__=="__main__": unittest.main()
