"""End-to-end checks using real temporary files and Flask's local test client."""
import csv
import hashlib
import io
import tempfile
import unittest
from pathlib import Path

import database
database._test_temp = tempfile.TemporaryDirectory()
database.DATABASE_DIR = Path(database._test_temp.name)
database.DATABASE_PATH = database.DATABASE_DIR / "test.sqlite"

import app as webapp
from hashing import sha256_file


class IntegritySystemTests(unittest.TestCase):
    def setUp(self):
        database.DATABASE_PATH.unlink(missing_ok=True)
        database.init_db()
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "lab"
        self.root.mkdir()
        (self.root / "intact.txt").write_text("unchanged", encoding="utf-8")
        (self.root / "modify.txt").write_text("before", encoding="utf-8")
        (self.root / "remove.txt").write_text("will disappear", encoding="utf-8")
        self.client = webapp.app.test_client()
        self.assertEqual(self.client.post("/files/add", data={"path": str(self.root)}).status_code, 302)

    def tearDown(self):
        self.temp.cleanup()

    def test_end_to_end(self):
        response = self.client.post("/baseline/create", data={"note":"test baseline"})
        self.assertEqual(response.status_code, 302)
        first = self.client.post("/verify")
        self.assertEqual(first.status_code, 302)
        with database.connect() as db:
            self.assertEqual(db.execute("SELECT intact FROM verification_sessions").fetchone()[0], 3)

        (self.root / "modify.txt").write_text("after change", encoding="utf-8")
        (self.root / "remove.txt").unlink()
        (self.root / "new.txt").write_text("new arrival", encoding="utf-8")
        second = self.client.post("/verify")
        sid = int(second.location.split("session=")[1])
        with database.connect() as db:
            statuses = {r["file_name"]:r["status"] for r in db.execute("SELECT file_name,status FROM verification_results WHERE session_id=?", (sid,))}
            self.assertEqual(statuses, {"intact.txt":"INTACT", "modify.txt":"MODIFIED", "remove.txt":"DELETED", "new.txt":"NEW"})
            changed = db.execute("SELECT id FROM verification_results WHERE session_id=? AND file_name='modify.txt'", (sid,)).fetchone()[0]
            deleted = db.execute("SELECT id FROM verification_results WHERE session_id=? AND file_name='remove.txt'", (sid,)).fetchone()[0]
        self.client.post(f"/changes/{changed}", data={"classification":"Expected", "reason":"Updated during lab", "remarks":"Test note"})
        self.client.post(f"/changes/{deleted}", data={"classification":"Unexpected", "reason":"Unexpected removal", "remarks":"Review needed"})
        with database.connect() as db:
            doc = db.execute("SELECT * FROM change_documentation WHERE result_id=?", (changed,)).fetchone()
            self.assertEqual((doc["classification"],doc["reason"]),("Expected","Updated during lab"))
            self.assertEqual(db.execute("SELECT classification FROM change_documentation WHERE result_id=?",(deleted,)).fetchone()[0],"Unexpected")
        page = self.client.get(f"/verify?session={sid}")
        self.assertIn(b"MODIFIED", page.data)
        self.assertEqual(self.client.get("/history").status_code, 200)
        with database.connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM verification_sessions").fetchone()[0], 2)
        csv_response = self.client.get(f"/reports/{sid}.csv")
        txt_response = self.client.get(f"/reports/{sid}.txt")
        self.assertIn(b"Updated during lab", csv_response.data)
        self.assertIn(b"DELETED", txt_response.data)
        self.assertEqual(len(list(csv.reader(io.StringIO(csv_response.data.decode())))), 7)
        for route in ("/", "/files", "/baseline", "/verify", "/changes", "/history", "/reports", "/about"):
            self.assertEqual(self.client.get(route).status_code, 200, route)

    def test_chunked_large_and_empty_hashes(self):
        empty = self.root / "empty.bin"
        empty.write_bytes(b"")
        large = self.root / "large.bin"
        payload = (b"chunk-test-" * 1000000)
        large.write_bytes(payload)
        self.assertEqual(sha256_file(empty), hashlib.sha256(b"").hexdigest())
        self.assertEqual(sha256_file(large), hashlib.sha256(payload).hexdigest())

    def test_symlink_is_rejected(self):
        target = self.root / "intact.txt"
        link = self.root / "link.txt"
        try:
            link.symlink_to(target)
        except (OSError, NotImplementedError):
            self.skipTest("Symlink creation is not available for this account")
        response = self.client.post("/files/add", data={"path":str(link)}, follow_redirects=True)
        self.assertIn(b"Symbolic links cannot be monitored", response.data)


if __name__ == "__main__":
    unittest.main()
