import tempfile
import unittest
from pathlib import Path
from awecybersearch.fleet_store import FleetStore


class UserRoleStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.store=FleetStore(Path(self.temp.name)/"roles.db")
        self.owner={"role":"owner","scopes":["*"],"subject_id":"owner-1"}

    def tearDown(self):
        self.store.close();self.temp.cleanup()

    def test_owner_assigns_scoped_operator(self):
        self.store.assign_user_role(self.owner,"operator-1","operator",["group:blue"])
        self.store.authorize_subject("operator-1","device:read","group:blue")
        with self.assertRaises(PermissionError):
            self.store.authorize_subject("operator-1","device:read","group:red")

    def test_non_owner_cannot_assign_roles(self):
        with self.assertRaises(PermissionError):
            self.store.assign_user_role({"role":"administrator","scopes":["*"]},"analyst-1","security_analyst",["group:blue"])

    def test_owner_role_cannot_be_granted_to_another_identity(self):
        with self.assertRaises(PermissionError):
            self.store.assign_user_role(self.owner,"second-owner","owner",["*"])


if __name__=="__main__": unittest.main()
