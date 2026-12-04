import unittest
from awecybersearch.agent import AgentState, apply_policy_snapshot, should_sync, validate_server_url
class AgentTests(unittest.TestCase):
    def test_snapshot_applies_for_matching_device(self):
        state=AgentState(device_id="device-001",policy_version=0,policy=None,connected=False)
        p={"policy_id":"baseline","version":3,"selector":{"device_ids":["device-001"]}}
        self.assertEqual(apply_policy_snapshot(state,p).policy_version,3)
    def test_other_device_rejected(self):
        state=AgentState(device_id="device-001",policy_version=0,policy=None,connected=False)
        with self.assertRaises(ValueError): apply_policy_snapshot(state,{"policy_id":"x","version":1,"selector":{"device_ids":["device-002"]}})
    def test_downgrade_rejected(self):
        state=AgentState(device_id="device-001",policy_version=3,policy={"version":3},connected=False)
        with self.assertRaises(ValueError): apply_policy_snapshot(state,{"policy_id":"x","version":2,"selector":{"device_ids":["device-001"]}})
    def test_offline_sync_interval(self):
        self.assertFalse(should_sync(100,110,60));self.assertTrue(should_sync(100,170,60))
    def test_server_requires_https(self):
        validate_server_url("https://security.example.org")
        with self.assertRaises(ValueError): validate_server_url("http://security.example.org")
if __name__=="__main__": unittest.main()
