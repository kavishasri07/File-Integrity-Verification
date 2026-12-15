"""Isolated functional and accessibility checks for the Flask app."""
import csv
import hashlib
import re
import tempfile
import unittest
from io import BytesIO, StringIO
from pathlib import Path

import database
import file_monitor

_test_database = tempfile.TemporaryDirectory(prefix="integrix-tests-")
database.DATABASE_URL = ""
database.DATABASE_DIR = Path(_test_database.name)
database.DATABASE_PATH = database.DATABASE_DIR / "test.sqlite"

import app as webapp
import hashing
from database import connect
from integrity_checker import create_baseline
from werkzeug.security import generate_password_hash


class IntegritySystemTests(unittest.TestCase):
    def setUp(self):
        database.DATABASE_PATH.unlink(missing_ok=True)
        database.init_db()
        with connect() as db:
            self.user_id = db.execute(
                "INSERT INTO users(username,email,first_name,second_name,password_hash,created_at) "
                "VALUES(?,?,?,?,?,?) RETURNING id",
                ("owner@example.com", "owner@example.com", "Test", "Owner",
                 generate_password_hash("a-test-password-that-is-long-enough"), "2026-01-01T00:00:00+00:00"),
            ).fetchone()[0]
            db.execute("DELETE FROM login_attempts")

        webapp.app.config.update(TESTING=True, WTF_CSRF_ENABLED=True)
        self.client = webapp.app.test_client()
        with self.client.session_transaction() as session:
            session["user_id"] = self.user_id
            session["username"] = "owner@example.com"
            session.permanent = True

        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "lab"
        self.root.mkdir()
        (self.root / "intact.txt").write_text("unchanged", encoding="utf-8")
        (self.root / "modify.txt").write_text("before", encoding="utf-8")
        (self.root / "remove.txt").write_text("will disappear", encoding="utf-8")

    def tearDown(self):
        self.temp.cleanup()

    def csrf_token(self, path):
        response = self.client.get(path)
        self.assertEqual(response.status_code, 200, path)
        match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
        self.assertIsNotNone(match, f"CSRF token missing from {path}")
        return match.group(1).decode()

    def add_target(self):
        token = self.csrf_token("/files")
        response = self.client.post("/files/add", data={"csrf_token": token, "path": str(self.root)})
        self.assertEqual(response.status_code, 302)

    def test_end_to_end_verification_and_reports(self):
        self.add_target()
        token = self.csrf_token("/baseline")
        response = self.client.post("/baseline/create", data={"csrf_token": token, "note": "test baseline"})
        self.assertEqual(response.status_code, 302)

        token = self.csrf_token("/verify")
        response = self.client.post("/verify", data={"csrf_token": token})
        self.assertEqual(response.status_code, 302)
        with connect() as db:
            self.assertEqual(db.execute("SELECT intact FROM verification_sessions").fetchone()[0], 3)

        (self.root / "modify.txt").write_text("after change", encoding="utf-8")
        (self.root / "remove.txt").unlink()
        (self.root / "new.txt").write_text("new arrival", encoding="utf-8")
        token = self.csrf_token("/verify")
        response = self.client.post("/verify", data={"csrf_token": token})
        session_id = int(response.location.split("session=")[1])
        with connect() as db:
            statuses = {row["file_name"]: row["status"] for row in db.execute(
                "SELECT file_name,status FROM verification_results WHERE session_id=?", (session_id,)
            )}
            self.assertEqual(statuses, {
                "intact.txt": "INTACT", "modify.txt": "MODIFIED",
                "remove.txt": "DELETED", "new.txt": "NEW",
            })
            changed = db.execute(
                "SELECT id FROM verification_results WHERE session_id=? AND file_name='modify.txt'", (session_id,)
            ).fetchone()[0]
            deleted = db.execute(
                "SELECT id FROM verification_results WHERE session_id=? AND file_name='remove.txt'", (session_id,)
            ).fetchone()[0]

        token = self.csrf_token("/changes")
        for result_id, classification, reason in (
            (changed, "Expected", "Updated during lab"),
            (deleted, "Unexpected", "Unexpected removal"),
        ):
            response = self.client.post(
                f"/changes/{result_id}",
                data={"csrf_token": token, "classification": classification, "reason": reason, "remarks": "Test note"},
            )
            self.assertEqual(response.status_code, 302)

        page = self.client.get(f"/verify?session={session_id}")
        self.assertIn(b"MODIFIED", page.data)
        self.assertEqual(self.client.get("/history").status_code, 200)
        csv_response = self.client.get(f"/reports/{session_id}.csv")
        txt_response = self.client.get(f"/reports/{session_id}.txt")
        self.assertIn(b"Updated during lab", csv_response.data)
        self.assertIn(b"DELETED", txt_response.data)
        self.assertEqual(len(list(csv.reader(StringIO(csv_response.data.decode())))), 7)
        for route in ("/", "/files", "/baseline", "/verify", "/changes", "/history", "/reports", "/about"):
            self.assertEqual(self.client.get(route).status_code, 200, route)

    def test_csrf_required_for_state_changes(self):
        response = self.client.post("/files/add", data={"path": str(self.root)})
        self.assertEqual(response.status_code, 400)
        with connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM monitored_files").fetchone()[0], 0)

    def test_records_are_scoped_to_the_account(self):
        self.add_target()
        with connect() as db:
            other_id = db.execute(
                "INSERT INTO users(username,email,first_name,second_name,password_hash,created_at) "
                "VALUES(?,?,?,?,?,?) RETURNING id",
                ("other@example.com", "other@example.com", "Other", "User", "hash", "2026-01-01T00:00:00+00:00"),
            ).fetchone()[0]
            target_id = db.execute("SELECT id FROM monitored_files WHERE user_id=?", (self.user_id,)).fetchone()[0]

        other_client = webapp.app.test_client()
        with other_client.session_transaction() as session:
            session["user_id"] = other_id
        response = other_client.get("/files")
        self.assertNotIn(str(self.root).encode(), response.data)
        token_match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
        self.assertIsNotNone(token_match)
        other_client.post(f"/files/{target_id}/remove", data={"csrf_token": token_match.group(1).decode()})
        with connect() as db:
            self.assertIsNotNone(db.execute("SELECT id FROM monitored_files WHERE id=? AND user_id=?", (target_id, self.user_id)).fetchone())

    def test_signup_validates_and_creates_account(self):
        anonymous = webapp.app.test_client()
        page = anonymous.get("/signup")
        token = re.search(rb'name="csrf_token" value="([^"]+)"', page.data).group(1).decode()
        response = anonymous.post("/signup", data={
            "csrf_token": token, "email": "new@example.com", "first_name": "New", "second_name": "User",
            "password": "a-long-test-password", "confirm_password": "a-long-test-password",
        })
        self.assertEqual(response.status_code, 302)
        with connect() as db:
            self.assertIsNotNone(db.execute("SELECT id FROM users WHERE email=?", ("new@example.com",)).fetchone())

    def test_login_and_logout_rotate_and_clear_session(self):
        anonymous = webapp.app.test_client()
        page = anonymous.get("/login")
        token = re.search(rb'name="csrf_token" value="([^"]+)"', page.data).group(1).decode()
        response = anonymous.post("/login", data={
            "csrf_token": token,
            "email": "owner@example.com",
            "password": "a-test-password-that-is-long-enough",
        })
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.location, "/")
        self.assertEqual(anonymous.get("/").status_code, 200)

        token_match = re.search(rb'name="csrf_token" value="([^"]+)"', anonymous.get("/").data)
        self.assertIsNotNone(token_match)
        response = anonymous.post("/logout", data={"csrf_token": token_match.group(1).decode()})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(anonymous.get("/").status_code, 302)

    def test_security_headers_and_keyboard_navigation(self):
        response = self.client.get("/")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertIn("default-src 'self'", response.headers["Content-Security-Policy"])
        self.assertEqual(response.headers["Cache-Control"], "private, no-store")
        self.assertIn(b"Skip to main content", response.data)
        self.assertIn(b'<nav aria-label="Primary">', response.data)
        self.assertIn(b'aria-current="page"', response.data)
        token = self.csrf_token("/files")
        announced = self.client.post("/files/add", data={
            "csrf_token": token, "path": str(self.root),
        }, follow_redirects=True)
        self.assertIn(b'role="status"', announced.data)

    def test_quick_check_hashes_upload_and_shows_accessible_result(self):
        payload = b"quick check payload"
        token = self.csrf_token("/quick-check")
        response = self.client.post("/quick-check", data={
            "csrf_token": token,
            "file": (BytesIO(payload), "sample.bin"),
            "expected_hash": hashlib.sha256(payload).hexdigest(),
        }, content_type="multipart/form-data")
        self.assertEqual(response.status_code, 200)
        self.assertIn(hashlib.sha256(payload).hexdigest().encode(), response.data)
        self.assertIn(b"MATCH", response.data)
        self.assertNotIn(b'role="alert"', self.client.get("/quick-check").data)

    def test_folder_scan_limit_is_enforced_while_yielding(self):
        for name in ("first.bin", "second.bin", "third.bin"):
            (self.root / name).touch()
        previous_limit = file_monitor.MAX_SCAN_FILES
        try:
            file_monitor.MAX_SCAN_FILES = 2
            with self.assertRaisesRegex(ValueError, "more than 2 files"):
                list(file_monitor.scan_target(self.root, "folder"))
        finally:
            file_monitor.MAX_SCAN_FILES = previous_limit

    def test_baseline_discards_partial_results_from_over_limit_target(self):
        for name in ("first.bin", "second.bin", "third.bin"):
            (self.root / name).touch()
        with connect() as db:
            db.execute(
                "INSERT INTO monitored_files(user_id,target_path,target_kind,added_at) VALUES(?,?,?,?)",
                (self.user_id, str(self.root), "folder", "2026-01-01T00:00:00+00:00"),
            )
        previous_limit = file_monitor.MAX_SCAN_FILES
        try:
            file_monitor.MAX_SCAN_FILES = 2
            with self.assertRaisesRegex(OSError, "No files could be scanned"):
                create_baseline("over-limit", self.user_id)
        finally:
            file_monitor.MAX_SCAN_FILES = previous_limit
        with connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM baselines").fetchone()[0], 0)

    def test_symlink_is_rejected(self):
        target = self.root / "intact.txt"
        link = self.root / "link.txt"
        try:
            link.symlink_to(target)
        except (OSError, NotImplementedError):
            self.skipTest("Symlink creation is not available for this account")
        token = self.csrf_token("/files")
        response = self.client.post("/files/add", data={"csrf_token": token, "path": str(link)}, follow_redirects=True)
        self.assertIn(b"Symbolic links cannot be monitored", response.data)

    def test_chunked_hash_reports_digest_and_size(self):
        path = self.root / "large.bin"
        payload = bytes(range(251)) * 20_000
        path.write_bytes(payload)
        previous_chunk_size = hashing.CHUNK_SIZE
        try:
            hashing.CHUNK_SIZE = 1024
            digest, size = hashing.sha256_file_info(path)
        finally:
            hashing.CHUNK_SIZE = previous_chunk_size
        self.assertEqual(digest, hashlib.sha256(payload).hexdigest())
        self.assertEqual(size, len(payload))
        self.assertEqual(hashing.sha256_file(self.root / "intact.txt"), hashlib.sha256(b"unchanged").hexdigest())

    def test_stream_hash_handles_empty_input(self):
        digest, size = hashing.sha256_stream(BytesIO(b""))
        self.assertEqual(digest, hashlib.sha256(b"").hexdigest())
        self.assertEqual(size, 0)


if __name__ == "__main__":
    unittest.main()
