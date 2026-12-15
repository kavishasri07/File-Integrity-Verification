import os
import secrets
from pathlib import Path
from datetime import timedelta

BASE_DIR = Path(__file__).resolve().parent
DATABASE_DIR = BASE_DIR / "database"
DATABASE_PATH = DATABASE_DIR / "integrity.db"
REPORT_DIR = BASE_DIR / "generated_reports"
CHUNK_SIZE = 8192
MAX_SCAN_FILES = 10000
IS_VERCEL = bool(os.environ.get("VERCEL"))

SECRET_KEY = os.environ.get("SECRET_KEY", "").strip()
if not SECRET_KEY:
    if IS_VERCEL:
        raise RuntimeError("SECRET_KEY must be configured for the hosted deployment.")
    key_path = Path.home() / ".integrix" / "secret_key"
    key_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with key_path.open("x", encoding="utf-8") as key_file:
            key_file.write(secrets.token_urlsafe(48))
    except FileExistsError:
        pass
    SECRET_KEY = key_path.read_text(encoding="utf-8").strip()
    if len(SECRET_KEY) < 32:
        raise RuntimeError("The local Integrix secret key is invalid. Remove ~/.integrix/secret_key to generate a new one.")

SESSION_LIFETIME = timedelta(hours=8)
MAX_UPLOAD_BYTES = 105 * 1024 * 1024
