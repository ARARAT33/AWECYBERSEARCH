import unittest
from awecybersearch.rbac import authorize, AuthorizationError
class RBACTests(unittest.TestCase):
    def test_owner_can_manage_policy(self):
        authorize({"role":"owner","scopes":["*"]},"policy:write","fleet:all")
    def test_operator_cannot_enroll_or_manage_roles(self):
        actor={"role":"operator","scopes":["group:blue"]}
        for action in ("device:enroll","role:write"):
            with self.assertRaises(AuthorizationError): authorize(actor,action,"group:blue")
    def test_scope_boundary(self):
        actor={"role":"operator","scopes":["group:blue"]}
        authorize(actor,"device:read","group:blue")
        with self.assertRaises(AuthorizationError): authorize(actor,"device:read","group:red")
    def test_unknown_role_or_action_denied(self):
        with self.assertRaises(AuthorizationError): authorize({"role":"unknown","scopes":["*"]},"device:read","group:blue")
        with self.assertRaises(AuthorizationError): authorize({"role":"owner","scopes":["*"]},"unknown:action","fleet:all")
if __name__=="__main__": unittest.main()
