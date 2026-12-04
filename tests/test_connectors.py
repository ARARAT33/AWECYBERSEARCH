import unittest
from awecybersearch.connectors import ConnectorManifest, ConnectorRequest, ConnectorRegistry, ConnectorError


class ConnectorContractTests(unittest.TestCase):
    def test_registers_read_only_connector_and_checks_scope(self):
        registry=ConnectorRegistry()
        manifest=ConnectorManifest("demo-db","database",("inventory","audit"),("database:read",))
        registry.register_manifest(manifest)
        request=ConnectorRequest("req-1","demo-db","audit","db-prod-01",{"credential_ref":"secret-store://db-read"})
        registry.validate_request(request,["db-prod-01"])
    def test_unapproved_target_is_rejected(self):
        registry=ConnectorRegistry()
        registry.register_manifest(ConnectorManifest("demo-web","web",("audit",),("web:read",)))
        request=ConnectorRequest("req-2","demo-web","audit","unapproved.example",{})
        with self.assertRaises(ConnectorError): registry.validate_request(request,[])
    def test_write_operation_is_not_allowed_in_read_only_contract(self):
        registry=ConnectorRegistry()
        registry.register_manifest(ConnectorManifest("demo-cloud","cloud",("inventory",),("cloud:read",)))
        request=ConnectorRequest("req-3","demo-cloud","delete-account","acct-1",{})
        with self.assertRaises(ConnectorError): registry.validate_request(request,["acct-1"])
    def test_inline_credentials_are_rejected(self):
        registry=ConnectorRegistry()
        registry.register_manifest(ConnectorManifest("demo-db","database",("audit",),("database:read",)))
        request=ConnectorRequest("req-4","demo-db","audit","db-1",{"password":"plain-text"})
        with self.assertRaises(ConnectorError): registry.validate_request(request,["db-1"])


if __name__=="__main__": unittest.main()
