import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from awecybersearch.fleet_store import FleetStore, FleetError


class FleetStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.store=FleetStore(Path(self.temp.name)/"fleet.db")
        self.token="device-enrollment-secret-token-0123456789"
        self.store.register_device({"role":"owner","scopes":["*"]},"device-001","group:blue","windows",self.token)

    def policy_envelope(self, version):
        now=datetime.now(timezone.utc)
        policy={"schema_version":"1.0","policy_id":"baseline","version":version,
          "issued_at":now.isoformat(),"expires_at":(now+timedelta(days=5)).isoformat(),
          "selector":{"device_ids":["device-001"],"groups":[],"platforms":["windows"]},
          "scope":{"domains":[],"cidrs":[],"database_ids":[],"cloud_account_ids":[],"office_tenant_ids":[]},
          "modules":{"host_audit":True,"file_integrity":False,"web_audit":False,"database_audit":False,"cloud_audit":False,"office_audit":False,"identity_audit":False,"network_audit":False},
          "controls":{"scan_interval_seconds":3600,"offline_grace_seconds":86400,"max_targets_per_scan":100},
          "approvals":{"remediation_required":True,"remote_admin_required":True,"policy_change_requires_owner":True}}
        return {"policy":policy,"signature":"a"*64,"signature_algorithm":"HMAC-SHA256"}

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def test_token_authentication_and_device_listing(self):
        self.assertTrue(self.store.authenticate_device("device-001",self.token))
        self.assertFalse(self.store.authenticate_device("device-001","wrong-token"))
        self.assertEqual(len(self.store.list_devices({"role":"owner","scopes":["*"]})),1)

    def test_revoked_device_cannot_authenticate(self):
        self.store.revoke_device({"role":"owner","scopes":["*"]},"device-001")
        self.assertFalse(self.store.authenticate_device("device-001",self.token))

    def test_policy_requires_matching_device_and_increasing_version(self):
        actor={"role":"owner","scopes":["*"]}
        envelope=self.policy_envelope(2)
        self.store.publish_policy(actor,"device-001",envelope)
        self.assertEqual(self.store.get_policy("device-001",self.token),envelope)
        with self.assertRaises(FleetError):
            self.store.publish_policy(actor,"device-001",envelope)

    def test_operator_cannot_publish_policy(self):
        actor={"role":"operator","scopes":["group:blue"]}
        envelope={"policy":{"policy_id":"baseline","version":1,"selector":{"device_ids":["device-001"]}},"signature":"signed","signature_algorithm":"HMAC-SHA256"}
        with self.assertRaises(PermissionError):
            self.store.publish_policy(actor,"device-001",envelope)

    def test_device_token_rotation_invalidates_previous_token(self):
        owner={"role":"owner","scopes":["*"]}
        replacement="new-device-token-secret-that-is-long-enough-123"
        self.store.rotate_device_token(owner,"device-001",replacement)
        self.assertFalse(self.store.authenticate_device("device-001",self.token))
        self.assertTrue(self.store.authenticate_device("device-001",replacement))

    def test_device_can_be_reassigned_to_another_group(self):
        owner={"role":"owner","scopes":["*"]}
        self.store.move_device(owner,"device-001","group:green")
        devices=self.store.list_devices(owner)
        self.assertEqual(devices[0]["resource_scope"],"group:green")

    def test_operator_cannot_move_device(self):
        operator={"role":"operator","scopes":["group:blue"]}
        with self.assertRaises(PermissionError):
            self.store.move_device(operator,"device-001","group:green")

    def test_audit_log_is_written_for_management_changes(self):
        self.store.revoke_device({"role":"owner","scopes":["*"]},"device-001")
        events=self.store.list_audit_events({"role":"owner","scopes":["*"]})
        self.assertTrue(any(e["action"]=="device.revoked" for e in events))


if __name__=="__main__": unittest.main()
