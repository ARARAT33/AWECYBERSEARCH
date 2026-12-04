import json
import threading
from datetime import datetime, timedelta, timezone
import unittest
from urllib.request import Request, urlopen
from urllib.error import HTTPError

from awecybersearch.controller_api import create_controller_server
from awecybersearch.fleet_store import FleetStore
from awecybersearch.policy import create_signed_policy


class ControllerAPITests(unittest.TestCase):
    def setUp(self):
        self.store=FleetStore()
        self.token="test-device-token-that-is-long-enough-012345"
        owner={"role":"owner","scopes":["*"]}
        self.store.register_device(owner,"device-001","group:blue","windows",self.token)
        now=datetime.now(timezone.utc)
        policy={"schema_version":"1.0","policy_id":"baseline","version":1,
          "issued_at":now.isoformat(),"expires_at":(now+timedelta(days=3)).isoformat(),
          "selector":{"device_ids":["device-001"],"groups":[],"platforms":["windows"]},
          "scope":{"domains":[],"cidrs":[],"database_ids":[],"cloud_account_ids":[],"office_tenant_ids":[]},
          "modules":{"host_audit":True,"file_integrity":False,"web_audit":False,"database_audit":False,"cloud_audit":False,"office_audit":False,"identity_audit":False,"network_audit":False},
          "controls":{"scan_interval_seconds":3600,"offline_grace_seconds":86400,"max_targets_per_scan":100},
          "approvals":{"remediation_required":True,"remote_admin_required":True,"policy_change_requires_owner":True}}
        key=b"controller-test-key-with-32-bytes-minimum"
        self.store.publish_policy(owner,"device-001",create_signed_policy(policy,key))
        self.server=create_controller_server(self.store,"127.0.0.1",0)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
        self.base=f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown();self.server.server_close();self.thread.join(timeout=2);self.store.close()

    def test_policy_endpoint_requires_device_token(self):
        request=Request(self.base+"/v1/agent/device-001/policy")
        with self.assertRaises(HTTPError) as error: urlopen(request)
        self.assertEqual(error.exception.code,401)

    def test_authenticated_device_receives_signed_policy(self):
        request=Request(self.base+"/v1/agent/device-001/policy",headers={"Authorization":"Bearer "+self.token})
        with urlopen(request) as response:
            payload=json.loads(response.read().decode("utf-8"))
        self.assertEqual(payload["policy"]["policy_id"],"baseline")
        self.assertEqual(payload["signature_algorithm"],"HMAC-SHA256")

    def test_unknown_routes_are_not_exposed(self):
        request=Request(self.base+"/admin")
        with self.assertRaises(HTTPError) as error: urlopen(request)
        self.assertEqual(error.exception.code,404)


if __name__=="__main__": unittest.main()
