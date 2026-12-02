"""Application configuration loaded from environment variables."""

import os
import secrets


class Config:
    """Runtime configuration for CookieVault."""

    APP_NAME = "CookieVault"
    COMPANY_NAME = "COOKIE LABS"
    CHALLENGE_NAME = "COOKIE AFTERLIFE"
    COMPETITION_NAME = "COOKIES CTF"
    SYSTEM_VERSION = "2.4.1-migration"

    BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    DATABASE_PATH = os.environ.get(
        "DATABASE_PATH",
        os.path.join(BASE_DIR, "data", "cookievault.db"),
    )

    CTF_FLAG = os.environ.get("CTF_FLAG", "COOKIES{the_old_cookie_never_expired}")
    DEBUG = os.environ.get("FLASK_DEBUG", "0") == "1"
    COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "0") == "1"

    # Per-instance random fallback if SECRET_KEY is not explicitly provided
    SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

    MODERN_COOKIE_NAME = "NX-AUTH"
    LEGACY_COOKIE_NAME = "NX-LEGACY"
    MODERN_TTL_SECONDS = 3600       # 1 hour
    LEGACY_TTL_SECONDS = 86400 * 30 # 30 days
