import tempfile
import unittest
from pathlib import Path
from awecybersearch.fleet_store import FleetStore, FleetError


class FleetStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.store=FleetStore(Path(self.temp.name)/"fleet.db")
        self.token="device-enrollment-secret-token-0123456789"
        self.store.register_device({"role":"owner","scopes":["*"]},"device-001","group:blue","windows",self.token)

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
        envelope={"policy":{"policy_id":"baseline","version":2,"selector":{"device_ids":["device-001"]}},"signature":"a"*64,"signature_algorithm":"HMAC-SHA256"}
        self.store.publish_policy(actor,"device-001",envelope)
        self.assertEqual(self.store.get_policy("device-001",self.token),envelope)
        with self.assertRaises(FleetError):
            self.store.publish_policy(actor,"device-001",envelope)

    def test_operator_cannot_publish_policy(self):
        actor={"role":"operator","scopes":["group:blue"]}
        envelope={"policy":{"policy_id":"baseline","version":1,"selector":{"device_ids":["device-001"]}},"signature":"signed","signature_algorithm":"HMAC-SHA256"}
        with self.assertRaises(PermissionError):
            self.store.publish_policy(actor,"device-001",envelope)

    def test_audit_log_is_written_for_management_changes(self):
        self.store.revoke_device({"role":"owner","scopes":["*"]},"device-001")
        events=self.store.list_audit_events({"role":"owner","scopes":["*"]})
        self.assertTrue(any(e["action"]=="device.revoked" for e in events))


if __name__=="__main__": unittest.main()
