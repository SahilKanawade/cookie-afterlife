"""Database seeding for CookieVault challenge fixtures."""

import secrets
from datetime import datetime, timedelta, timezone
from werkzeug.security import generate_password_hash

from database.db import db_session, init_db


LEGACY_EMPLOYEE_USERNAME = "elena.vance"
LEGACY_EMPLOYEE_DISPLAY = "Elena Vance (Senior Archivist)"


def _utc_iso(offset_seconds: int = 0) -> str:
    dt = datetime.now(timezone.utc) + timedelta(seconds=offset_seconds)
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def seed_database(db_path: str) -> None:
    """Seed challenge configuration, legacy employee fixture, and archive records."""
    init_db(db_path)

    with db_session(db_path) as conn:
        # 1. Per-instance secret in challenge_config
        existing_secret = conn.execute(
            "SELECT value FROM challenge_config WHERE key = ?",
            ("instance_secret",),
        ).fetchone()
        if not existing_secret:
            conn.execute(
                "INSERT INTO challenge_config (key, value) VALUES (?, ?)",
                ("instance_secret", secrets.token_hex(32)),
            )

        conn.execute(
            """
            INSERT INTO challenge_config (key, value)
            VALUES (?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')
            """,
            ("migration_version", "v2.4.1-compat"),
        )

        # 2. Seed dedicated legacy employee account (non-loginable random password)
        emp = conn.execute(
            "SELECT id FROM users WHERE username = ?",
            (LEGACY_EMPLOYEE_USERNAME,),
        ).fetchone()

        if not emp:
            random_pw = secrets.token_urlsafe(40)
            cur = conn.execute(
                """
                INSERT INTO users (username, password_hash, role, display_name)
                VALUES (?, ?, ?, ?)
                """,
                (
                    LEGACY_EMPLOYEE_USERNAME,
                    generate_password_hash(random_pw),
                    "employee",
                    LEGACY_EMPLOYEE_DISPLAY,
                ),
            )
            emp_id = cur.lastrowid
        else:
            emp_id = emp["id"]

        # 3. Seed her logged-out modern session (demonstrates logout occurred on v2)
        existing_mod = conn.execute(
            "SELECT id FROM modern_sessions WHERE user_id = ?",
            (emp_id,),
        ).fetchone()
        if not existing_mod:
            conn.execute(
                """
                INSERT INTO modern_sessions (token, user_id, is_active, expires_at, logged_out_at)
                VALUES (?, ?, 0, ?, ?)
                """,
                (
                    f"nxa_{secrets.token_urlsafe(24)}",
                    emp_id,
                    _utc_iso(3600),
                    _utc_iso(-1800),
                ),
            )

        # 4. Seed her surviving legacy session (active in legacy_sessions!)
        existing_leg = conn.execute(
            "SELECT id FROM legacy_sessions WHERE user_id = ? AND is_active = 1",
            (emp_id,),
        ).fetchone()
        if not existing_leg:
            conn.execute(
                """
                INSERT INTO legacy_sessions (token, user_id, is_active, origin, expires_at)
                VALUES (?, ?, 1, ?, ?)
                """,
                (
                    f"nxl_{secrets.token_urlsafe(24)}",
                    emp_id,
                    "v1-pre-cutover-archivist",
                    _utc_iso(86400 * 30),
                ),
            )

        # 5. Seed restricted Cookie Archives records
        records = [
            (
                "ARC-2024-01",
                "CookieVault v1->v2 Session Cutover Postmortem",
                "Platform Security",
                "RESTRICTED",
                "Legacy NX-LEGACY tokens were retained for backward compatibility with internal archivist tools. Logout handler only revokes NX-AUTH.",
            ),
            (
                "ARC-2024-07",
                "Zero-Trust Deprecation Schedule (Delayed)",
                "Identity Engineering",
                "CONFIDENTIAL",
                "Full removal of NX-LEGACY fallback postponed to Q4 pending legacy archive client upgrade.",
            ),
            (
                "ARC-2025-03",
                "Offboarded Archivist Token Retention Notice",
                "Internal Audit",
                "RESTRICTED",
                "Pre-migration sessions issued under v1-compat remain valid until natural 30-day TTL expiration.",
            ),
        ]
        for code, title, dept, classification, summary in records:
            conn.execute(
                """
                INSERT OR IGNORE INTO employee_records
                    (record_code, title, department, classification, summary)
                VALUES (?, ?, ?, ?, ?)
                """,
                (code, title, dept, classification, summary),
            )


def reset_challenge_data(db_path: str) -> None:
    """Clear all runtime data and re-seed fresh fixtures."""
    init_db(db_path)
    with db_session(db_path) as conn:
        conn.execute("DELETE FROM modern_sessions;")
        conn.execute("DELETE FROM legacy_sessions;")
        conn.execute("DELETE FROM users;")
        conn.execute("DELETE FROM employee_records;")
        conn.execute("DELETE FROM challenge_config;")
    seed_database(db_path)
