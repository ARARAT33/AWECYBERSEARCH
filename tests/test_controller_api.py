import json
import threading
import unittest
from urllib.request import Request, urlopen
from urllib.error import HTTPError

from awecybersearch.controller_api import create_controller_server
from awecybersearch.fleet_store import FleetStore


class ControllerAPITests(unittest.TestCase):
    def setUp(self):
        self.store=FleetStore()
        self.token="test-device-token-that-is-long-enough-012345"
        self.store.register_device({"role":"owner","scopes":["*"]},"device-001","group:blue","windows",self.token)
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

    def test_unknown_routes_are_not_exposed(self):
        request=Request(self.base+"/admin")
        with self.assertRaises(HTTPError) as error: urlopen(request)
        self.assertEqual(error.exception.code,404)


if __name__=="__main__": unittest.main()
