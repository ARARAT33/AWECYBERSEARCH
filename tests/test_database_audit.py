import sqlite3
import tempfile
import unittest
from pathlib import Path
from awecybersearch.database_audit import DatabaseAuditError, audit_sqlite_database

class SQLiteAuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "sample.db"
        with sqlite3.connect(self.path) as db:
            db.execute("CREATE TABLE accounts (id INTEGER PRIMARY KEY, email TEXT NOT NULL)")
            db.execute("INSERT INTO accounts(email) VALUES ('private@example.org')")
            db.execute("CREATE INDEX idx_accounts_email ON accounts(email)")
            db.execute("CREATE VIEW account_view AS SELECT id FROM accounts")
    def tearDown(self):
        self.temp.cleanup()
    def test_inventory_is_read_only_and_does_not_return_rows(self):
        report = audit_sqlite_database(str(self.path), [str(self.path)])
        self.assertTrue(report["read_only"])
        self.assertFalse(report["table_rows_read"])
        self.assertEqual(report["summary"]["tables"], 1)
        self.assertEqual(report["tables"][0]["columns"][1]["name"], "email")
        self.assertNotIn("private@example.org", str(report))
    def test_unapproved_database_is_rejected(self):
        with self.assertRaises(DatabaseAuditError):
            audit_sqlite_database(str(self.path), [])
    def test_timeout_is_bounded(self):
        with self.assertRaises(DatabaseAuditError):
            audit_sqlite_database(str(self.path), [str(self.path)], timeout_seconds=90)
    def test_missing_database_is_rejected(self):
        with self.assertRaises(DatabaseAuditError):
            audit_sqlite_database(str(self.path)+"-missing", [str(self.path)])

if __name__ == "__main__":
    unittest.main()
