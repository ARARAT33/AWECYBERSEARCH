import unittest
from awecybersearch.agent import AgentState, apply_policy_snapshot, should_sync, validate_server_url, load_offline_state
class AgentTests(unittest.TestCase):
    def test_snapshot_applies_for_matching_device(self):
        state=AgentState(device_id="device-001",policy_version=0,policy=None,connected=False)
        p={"policy_id":"baseline","version":3,"selector":{"device_ids":["device-001"]}}
        self.assertEqual(apply_policy_snapshot(state,p).policy_version,3)
    def test_other_device_rejected(self):
        state=AgentState(device_id="device-001",policy_version=0,policy=None,connected=False)
        with self.assertRaises(ValueError): apply_policy_snapshot(state,{"policy_id":"x","version":1,"selector":{"device_ids":["device-002"]}})
    def test_group_policy_can_select_enrolled_group(self):
        state=AgentState(device_id="device-007",policy_version=0,policy=None,connected=False,groups=("group:blue",),platform="linux")
        policy={"policy_id":"blue-baseline","version":1,"selector":{"device_ids":[],"groups":["group:blue"],"platforms":["linux"]}}
        self.assertEqual(apply_policy_snapshot(state,policy).policy_version,1)

    def test_platform_mismatch_is_rejected(self):
        state=AgentState(device_id="device-001",policy_version=0,policy=None,connected=False,platform="windows")
        policy={"policy_id":"linux-only","version":1,"selector":{"device_ids":["device-001"],"groups":[],"platforms":["linux"]}}
        with self.assertRaises(ValueError): apply_policy_snapshot(state,policy)

    def test_downgrade_rejected(self):
        state=AgentState(device_id="device-001",policy_version=3,policy={"version":3},connected=False)
        with self.assertRaises(ValueError): apply_policy_snapshot(state,{"policy_id":"x","version":2,"selector":{"device_ids":["device-001"]}})
    def test_offline_sync_interval(self):
        self.assertFalse(should_sync(100,110,60));self.assertTrue(should_sync(100,170,60))
    def test_offline_state_loads_cached_policy(self):
        import tempfile
        from datetime import datetime, timedelta, timezone
        from pathlib import Path
        from awecybersearch.policy import create_signed_policy, save_policy_cache
        key=b"per-agent-secret-that-is-at-least-32-bytes"
        now=datetime.now(timezone.utc)
        policy={"schema_version":"1.0","policy_id":"baseline","version":1,
          "issued_at":now.isoformat(),"expires_at":(now+timedelta(days=1)).isoformat(),
          "selector":{"device_ids":["device-001"],"groups":[],"platforms":["windows"]},
          "scope":{"domains":[],"cidrs":[],"database_ids":[],"cloud_account_ids":[],"office_tenant_ids":[]},
          "modules":{"host_audit":True,"file_integrity":False,"web_audit":False,"database_audit":False,"cloud_audit":False,"office_audit":False,"identity_audit":False,"network_audit":False},
          "controls":{"scan_interval_seconds":3600,"offline_grace_seconds":86400,"max_targets_per_scan":100},
          "approvals":{"remediation_required":True,"remote_admin_required":True,"policy_change_requires_owner":True}}
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/"policy.json"
            save_policy_cache(create_signed_policy(policy,key),path)
            cached=load_offline_state("device-001",str(path),key)
            self.assertFalse(cached.connected)
            self.assertEqual(cached.policy_version,1)

    def test_server_requires_https(self):
        validate_server_url("https://security.example.org")
        with self.assertRaises(ValueError): validate_server_url("http://security.example.org")
if __name__=="__main__": unittest.main()
