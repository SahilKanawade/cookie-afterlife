"""Authentication, session resolution, and cookie lifecycle helpers."""

import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional

from flask import current_app, request
from werkzeug.security import check_password_hash, generate_password_hash

from database.db import db_session


USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]{3,32}$")
RESERVED_USERNAMES = {"elena.vance", "admin", "administrator", "root", "system", "archivist"}


@dataclass
class AuthContext:
    """Resolved authentication state for an incoming HTTP request."""

    authenticated: bool
    user_id: Optional[int] = None
    username: Optional[str] = None
    display_name: Optional[str] = None
    role: Optional[str] = None
    auth_mechanism: str = "none"
    modern_active: bool = False
    legacy_active: bool = False
    logout_status: str = "unauthenticated"
    modern_expires_at: Optional[str] = None
    legacy_expires_at: Optional[str] = None
    legacy_origin: Optional[str] = None


def validate_registration(username: str, password: str) -> Optional[str]:
    """Validate registration input. Returns error message or None."""
    if not username or not USERNAME_RE.match(username):
        return "Username must be 3-32 characters (letters, numbers, '.', '_', '-')."
    if username.lower() in RESERVED_USERNAMES:
        return "That username is reserved for internal COOKIE LABS personnel."
    if not password or len(password) < 6 or len(password) > 128:
        return "Password must be between 6 and 128 characters."
    return None


def register_user(db_path: str, username: str, password: str) -> tuple[bool, str]:
    """Create a standard user account with hashed password."""
    err = validate_registration(username, password)
    if err:
        return False, err

    pw_hash = generate_password_hash(password)
    with db_session(db_path) as conn:
        existing = conn.execute(
            "SELECT id FROM users WHERE LOWER(username) = LOWER(?)",
            (username,),
        ).fetchone()
        if existing:
            return False, "Username is already registered."

        conn.execute(
            """
            INSERT INTO users (username, password_hash, role, display_name)
            VALUES (?, ?, 'user', ?)
            """,
            (username, pw_hash, username),
        )
    return True, "Account created successfully."


def authenticate_credentials(db_path: str, username: str, password: str) -> Optional[dict]:
    """Verify username and password against stored hash."""
    if not username or not password:
        return None
    with db_session(db_path) as conn:
        row = conn.execute(
            "SELECT id, username, password_hash, role, display_name FROM users WHERE username = ?",
            (username,),
        ).fetchone()
    if not row or not check_password_hash(row["password_hash"], password):
        return None
    return dict(row)


def _utc_expiry(seconds: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).strftime("%Y-%m-%d %H:%M:%S")


def create_dual_sessions(db_path: str, user_id: int, modern_ttl: int, legacy_ttl: int) -> tuple[str, str]:
    """Issue both NX-AUTH (modern) and NX-LEGACY (compatibility) session tokens."""
    modern_token = f"nxa_{secrets.token_urlsafe(24)}"
    legacy_token = f"nxl_{secrets.token_urlsafe(24)}"

    with db_session(db_path) as conn:
        conn.execute(
            """
            INSERT INTO modern_sessions (token, user_id, is_active, expires_at)
            VALUES (?, ?, 1, ?)
            """,
            (modern_token, user_id, _utc_expiry(modern_ttl)),
        )
        conn.execute(
            """
            INSERT INTO legacy_sessions (token, user_id, is_active, origin, expires_at)
            VALUES (?, ?, 1, 'v1-compat', ?)
            """,
            (legacy_token, user_id, _utc_expiry(legacy_ttl)),
        )

    return modern_token, legacy_token


def invalidate_modern_session(db_path: str, modern_token: Optional[str]) -> bool:
    """
    Invalidate only the modern NX-AUTH session on logout.

    Intentional Cookie Afterlife flaw: the corresponding NX-LEGACY session
    in legacy_sessions is NOT invalidated during logout.
    """
    if not modern_token:
        return False
    with db_session(db_path) as conn:
        cur = conn.execute(
            """
            UPDATE modern_sessions
            SET is_active = 0, logged_out_at = datetime('now')
            WHERE token = ? AND is_active = 1
            """,
            (modern_token,),
        )
        return cur.rowcount > 0


def resolve_request_auth(db_path: str) -> AuthContext:
    """
    Resolve current request identity from NX-AUTH and NX-LEGACY cookies.

    1. Modern NX-AUTH takes priority when valid and active.
    2. If NX-AUTH is absent or inactive, falls back to NX-LEGACY.
    """
    modern_name = current_app.config["MODERN_COOKIE_NAME"]
    legacy_name = current_app.config["LEGACY_COOKIE_NAME"]

    modern_token = request.cookies.get(modern_name)
    legacy_token = request.cookies.get(legacy_name)

    with db_session(db_path) as conn:
        modern_row = None
        modern_revoked = False
        if modern_token:
            modern_row = conn.execute(
                """
                SELECT m.is_active, m.expires_at, m.logged_out_at,
                       u.id AS user_id, u.username, u.display_name, u.role
                FROM modern_sessions m
                JOIN users u ON u.id = m.user_id
                WHERE m.token = ?
                """,
                (modern_token,),
            ).fetchone()
            if modern_row and modern_row["is_active"] == 0:
                modern_revoked = True

        legacy_row = None
        if legacy_token:
            legacy_row = conn.execute(
                """
                SELECT l.is_active, l.expires_at, l.origin,
                       u.id AS user_id, u.username, u.display_name, u.role
                FROM legacy_sessions l
                JOIN users u ON u.id = l.user_id
                WHERE l.token = ?
                  AND l.is_active = 1
                  AND l.expires_at > datetime('now')
                """,
                (legacy_token,),
            ).fetchone()

        # Priority 1: Valid, active, non-expired NX-AUTH
        if modern_row and modern_row["is_active"] == 1:
            not_expired = conn.execute(
                "SELECT 1 FROM modern_sessions WHERE token = ? AND expires_at > datetime('now')",
                (modern_token,),
            ).fetchone()
            if not_expired:
                return AuthContext(
                    authenticated=True,
                    user_id=modern_row["user_id"],
                    username=modern_row["username"],
                    display_name=modern_row["display_name"],
                    role=modern_row["role"],
                    auth_mechanism="NX-AUTH (Modern v2)",
                    modern_active=True,
                    legacy_active=bool(legacy_row),
                    logout_status="active_session",
                    modern_expires_at=modern_row["expires_at"],
                    legacy_expires_at=legacy_row["expires_at"] if legacy_row else None,
                    legacy_origin=legacy_row["origin"] if legacy_row else None,
                )

        # Priority 2 (Vulnerable Fallback): NX-LEGACY when NX-AUTH is absent/inactive
        if legacy_row:
            logout_state = (
                "modern_session_invalidated"
                if modern_revoked or not modern_token
                else "modern_session_expired"
            )
            return AuthContext(
                authenticated=True,
                user_id=legacy_row["user_id"],
                username=legacy_row["username"],
                display_name=legacy_row["display_name"],
                role=legacy_row["role"],
                auth_mechanism="NX-LEGACY (Legacy v1 Fallback)",
                modern_active=False,
                legacy_active=True,
                logout_status=logout_state,
                modern_expires_at=None,
                legacy_expires_at=legacy_row["expires_at"],
                legacy_origin=legacy_row["origin"],
            )

    return AuthContext(
        authenticated=False,
        logout_status="modern_session_invalidated" if modern_revoked else "unauthenticated",
    )
