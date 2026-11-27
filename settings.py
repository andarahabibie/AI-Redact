"""Konfigurasi terpusat. Gagal menyala jika konfigurasi keamanan inti tidak lengkap."""
import os
from pathlib import Path
from urllib.parse import urlparse

REDIS_URL = os.environ.get("REDIS_URL", "redis://redis:6379/0")
APP_ORIGIN = os.environ.get("APP_ORIGIN", "").rstrip("/")
GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID", "")
GOOGLE_CLIENT_SECRET = os.environ.get("GOOGLE_CLIENT_SECRET", "")
GOOGLE_REDIRECT_URI = os.environ.get("GOOGLE_REDIRECT_URI", "")
ALLOWED_EDITORS = frozenset(x.strip().lower() for x in os.environ.get("ALLOWED_EDITORS", "").split(",") if x.strip())
ALLOWED_DOMAIN = os.environ.get("ALLOWED_DOMAIN", "").strip().lower().lstrip("@")
WORK_DIR = Path(os.environ.get("PII_WORK_DIR", "./pii-work"))
SESSION_TTL = 8 * 3600
DOC_TTL = int(os.environ.get("PII_DOC_TTL", "3600"))
MAX_BYTES = 25 * 1024 * 1024
MAX_PAGES = 500
MAX_ACTIVE_DOCS = int(os.environ.get("MAX_ACTIVE_DOCS", "200"))
MAX_USER_DOCS = int(os.environ.get("MAX_USER_DOCS", "10"))
MAX_TEXT_PREVIEW = 12000
MAX_JSON_BYTES = 512 * 1024
PUBLIC_CORS = [APP_ORIGIN] if APP_ORIGIN else []
QUEUE = "pii_heavy"


def validate_security_config():
    if not (APP_ORIGIN and GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET and GOOGLE_REDIRECT_URI):
        raise RuntimeError("APP_ORIGIN dan kredensial Google OAuth wajib diatur")
    is_local_http = APP_ORIGIN.startswith(("http://127.0.0.1", "http://localhost", "http://172.20.100.30"))
    if not (APP_ORIGIN.startswith("https://") or is_local_http):
        raise RuntimeError("APP_ORIGIN wajib HTTPS")
    if GOOGLE_REDIRECT_URI != f"{APP_ORIGIN}/auth/google/callback":
        raise RuntimeError("GOOGLE_REDIRECT_URI harus sesuai dengan origin aplikasi")
    if not (ALLOWED_EDITORS or ALLOWED_DOMAIN):
        raise RuntimeError("ALLOWED_EDITORS atau ALLOWED_DOMAIN wajib diisi")
    parsed = urlparse(APP_ORIGIN)
    if not parsed.netloc or parsed.username or parsed.password or parsed.path not in ("", "/"):
        raise RuntimeError("APP_ORIGIN tidak valid")
    if DOC_TTL < 600 or DOC_TTL > 86400:
        raise RuntimeError("PII_DOC_TTL harus 600..86400")