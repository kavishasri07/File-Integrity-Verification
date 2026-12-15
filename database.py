import sqlite3
from contextlib import contextmanager

from config import DATABASE_DIR, DATABASE_PATH


@contextmanager
def connect():
    DATABASE_DIR.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DATABASE_PATH)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def init_db():
    with connect() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE,
            email TEXT, first_name TEXT, second_name TEXT,
            password_hash TEXT NOT NULL, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS baselines (
            id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL,
            file_count INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS monitored_files (
            id INTEGER PRIMARY KEY AUTOINCREMENT, target_path TEXT NOT NULL UNIQUE,
            target_kind TEXT NOT NULL CHECK(target_kind IN ('file','folder')), added_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS baseline_files (
            id INTEGER PRIMARY KEY AUTOINCREMENT, baseline_id INTEGER NOT NULL REFERENCES baselines(id),
            file_path TEXT NOT NULL, file_name TEXT NOT NULL, file_size INTEGER NOT NULL,
            sha256 TEXT NOT NULL, recorded_at TEXT NOT NULL,
            UNIQUE(baseline_id,file_path)
        );
        CREATE TABLE IF NOT EXISTS verification_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT, baseline_id INTEGER REFERENCES baselines(id),
            verified_at TEXT NOT NULL, total_files INTEGER NOT NULL DEFAULT 0,
            intact INTEGER NOT NULL DEFAULT 0, modified INTEGER NOT NULL DEFAULT 0,
            deleted INTEGER NOT NULL DEFAULT 0, new_files INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS verification_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT, session_id INTEGER NOT NULL REFERENCES verification_sessions(id),
            file_path TEXT NOT NULL, file_name TEXT NOT NULL, original_hash TEXT, current_hash TEXT,
            status TEXT NOT NULL CHECK(status IN ('INTACT','MODIFIED','DELETED','NEW')),
            verified_at TEXT NOT NULL, file_size INTEGER
        );
        CREATE TABLE IF NOT EXISTS change_documentation (
            id INTEGER PRIMARY KEY AUTOINCREMENT, result_id INTEGER NOT NULL UNIQUE REFERENCES verification_results(id),
            classification TEXT NOT NULL CHECK(classification IN ('Expected','Unexpected')),
            reason TEXT NOT NULL, remarks TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_results_session ON verification_results(session_id);
        CREATE INDEX IF NOT EXISTS idx_baseline_files_baseline ON baseline_files(baseline_id);
        """)
        # Add account profile fields without removing accounts from earlier releases.
        user_columns = {row[1] for row in db.execute("PRAGMA table_info(users)")}
        for column in ("email", "first_name", "second_name"):
            if column not in user_columns:
                db.execute(f"ALTER TABLE users ADD COLUMN {column} TEXT")
        db.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email ON users(email) WHERE email IS NOT NULL")
