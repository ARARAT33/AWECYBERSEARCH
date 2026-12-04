import unittest
from awecybersearch.integrations import IntegrationRegistry, IntegrationError
class IntegrationTests(unittest.TestCase):
    def test_supported_integration_families(self):
        categories={x["category"] for x in IntegrationRegistry().list()}
        self.assertTrue({"endpoint","cloud","web","database","identity","office"} <= categories)
    def test_web_target_requires_explicit_allowlist(self):
        registry=IntegrationRegistry()
        with self.assertRaises(IntegrationError): registry.validate_target("web","https://unapproved.example.org",[])
        registry.validate_target("web","https://portal.example.org",["portal.example.org"])
    def test_unknown_integration_rejected(self):
        with self.assertRaises(IntegrationError): IntegrationRegistry().get("unknown")
if __name__=="__main__": unittest.main()
