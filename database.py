import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from config import DATABASE_DIR, DATABASE_PATH

DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()


class CompatRow:
    """Small row wrapper supporting both SQLite's name and index access."""
    def __init__(self, values, columns):
        self._values = tuple(values)
        self._columns = tuple(columns)

    def __getitem__(self, key):
        if isinstance(key, str):
            key = self._columns.index(key)
        return self._values[key]

    def __iter__(self):
        return iter(self._values)

    def __len__(self):
        return len(self._values)


class PgCursor:
    def __init__(self, cursor):
        self._cursor = cursor
        self.lastrowid = None

    def fetchone(self):
        row = self._cursor.fetchone()
        if row is None:
            return None
        return CompatRow(row, [d.name for d in self._cursor.description])

    def fetchall(self):
        columns = [d.name for d in self._cursor.description]
        return [CompatRow(row, columns) for row in self._cursor.fetchall()]

    @property
    def rowcount(self):
        return self._cursor.rowcount


class PgConnection:
    def __init__(self, raw):
        self.raw = raw

    def execute(self, sql, params=()):
        sql = sql.strip()
        if sql.upper().startswith("INSERT OR IGNORE INTO"):
            sql = sql.replace("INSERT OR IGNORE INTO", "INSERT INTO", 1) + " ON CONFLICT DO NOTHING"
        sql = sql.replace("?", "%s")
        cursor = self.raw.execute(sql, params)
        return PgCursor(cursor)

    def executescript(self, script):
        # The schema only contains semicolon-terminated statements, not procedural blocks.
        for statement in script.split(";"):
            if statement.strip():
                statement = statement.replace("INTEGER PRIMARY KEY AUTOINCREMENT", "SERIAL PRIMARY KEY")
                self.raw.execute(statement)

    def commit(self):
        self.raw.commit()

    def rollback(self):
        self.raw.rollback()

    def close(self):
        self.raw.close()


@contextmanager
def connect():
    if DATABASE_URL:
        import psycopg

        def row_factory(cursor):
            if cursor.description is None:
                return lambda values: values
            columns = [d.name for d in cursor.description]
            return lambda values: CompatRow(values, columns)

        raw = psycopg.connect(DATABASE_URL, row_factory=row_factory)
        db = PgConnection(raw)
    else:
        DATABASE_DIR.mkdir(parents=True, exist_ok=True)
        raw = sqlite3.connect(DATABASE_PATH)
        raw.row_factory = sqlite3.Row
        raw.execute("PRAGMA foreign_keys = ON")
        db = raw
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
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER REFERENCES users(id), created_at TEXT NOT NULL,
            file_count INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS monitored_files (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER REFERENCES users(id), target_path TEXT NOT NULL UNIQUE,
            target_kind TEXT NOT NULL CHECK(target_kind IN ('file','folder')), added_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS baseline_files (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER REFERENCES users(id), baseline_id INTEGER NOT NULL REFERENCES baselines(id),
            file_path TEXT NOT NULL, file_name TEXT NOT NULL, file_size INTEGER NOT NULL,
            sha256 TEXT NOT NULL, recorded_at TEXT NOT NULL,
            UNIQUE(baseline_id,file_path)
        );
        CREATE TABLE IF NOT EXISTS verification_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER REFERENCES users(id), baseline_id INTEGER REFERENCES baselines(id),
            verified_at TEXT NOT NULL, total_files INTEGER NOT NULL DEFAULT 0,
            intact INTEGER NOT NULL DEFAULT 0, modified INTEGER NOT NULL DEFAULT 0,
            deleted INTEGER NOT NULL DEFAULT 0, new_files INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS verification_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER REFERENCES users(id), session_id INTEGER NOT NULL REFERENCES verification_sessions(id),
            file_path TEXT NOT NULL, file_name TEXT NOT NULL, original_hash TEXT, current_hash TEXT,
            status TEXT NOT NULL CHECK(status IN ('INTACT','MODIFIED','DELETED','NEW')),
            verified_at TEXT NOT NULL, file_size INTEGER
        );
        CREATE TABLE IF NOT EXISTS change_documentation (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER REFERENCES users(id), result_id INTEGER NOT NULL UNIQUE REFERENCES verification_results(id),
            classification TEXT NOT NULL CHECK(classification IN ('Expected','Unexpected')),
            reason TEXT NOT NULL, remarks TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS login_attempts (
            source_key TEXT NOT NULL, attempted_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_results_session ON verification_results(session_id);
        CREATE INDEX IF NOT EXISTS idx_baseline_files_baseline ON baseline_files(baseline_id);
        """)
        if DATABASE_URL:
            columns = {r[0] for r in db.execute("SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='users'").fetchall()}
        else:
            columns = {row[1] for row in db.execute("PRAGMA table_info(users)").fetchall()}
        for column in ("email", "first_name", "second_name"):
            if column not in columns:
                db.execute(f"ALTER TABLE users ADD COLUMN {column} TEXT")
        db.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email ON users(email) WHERE email IS NOT NULL")
        owner_tables = ("baselines", "monitored_files", "baseline_files", "verification_sessions", "verification_results", "change_documentation")
        for table in owner_tables:
            if DATABASE_URL:
                table_columns = {r[0] for r in db.execute("SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=?", (table,)).fetchall()}
            else:
                table_columns = {r[1] for r in db.execute(f"PRAGMA table_info({table})").fetchall()}
            if "user_id" not in table_columns:
                db.execute(f"ALTER TABLE {table} ADD COLUMN user_id INTEGER REFERENCES users(id)")
            db.execute(f"UPDATE {table} SET user_id=(SELECT MIN(id) FROM users) WHERE user_id IS NULL AND EXISTS(SELECT 1 FROM users)")
            db.execute(f"CREATE INDEX IF NOT EXISTS idx_{table}_user_id ON {table}(user_id)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_login_attempts_key_time ON login_attempts(source_key,attempted_at)")
