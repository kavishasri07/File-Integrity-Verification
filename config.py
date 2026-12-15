import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATABASE_DIR = BASE_DIR / "database"
DATABASE_PATH = DATABASE_DIR / "integrity.db"
REPORT_DIR = BASE_DIR / "generated_reports"
CHUNK_SIZE = 8192
MAX_SCAN_FILES = 10000
SECRET_KEY = os.environ.get("SECRET_KEY", "local-file-integrity-lab-change-this-key")
IS_VERCEL = bool(os.environ.get("VERCEL"))
