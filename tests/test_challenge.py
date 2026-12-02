"""Automated backend integration tests for CookieVault (COOKIE AFTERLIFE)."""

import os
import sys
import tempfile

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from backend.app import create_app
from database.db import db_session
from database.seed import LEGACY_EMPLOYEE_USERNAME


@pytest.fixture()
def app_instance():
    """Create an isolated Flask app with a temporary SQLite database."""
    fd, db_path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    custom_flag = "COOKIES{test_flag_afterlife_999}"
    app = create_app(
        {
            "TESTING": True,
            "DATABASE_PATH": db_path,
            "CTF_FLAG": custom_flag,
        }
    )
    yield app
    if os.path.exists(db_path):
        os.remove(db_path)


@pytest.fixture()
def client(app_instance):
    return app_instance.test_client()


def _register_and_login(client, username="researcher1", password="Password123!"):
    r1 = client.post("/register", json={"username": username, "password": password})
    assert r1.status_code == 201
    r2 = client.post("/login", json={"username": username, "password": password})
    assert r2.status_code == 200
    return r2


def test_01_registration_and_duplicate_protection(client):
    r1 = client.post("/register", json={"username": "alice_ctf", "password": "SecurePass1!"})
    assert r1.status_code == 201

    r_dup = client.post("/register", json={"username": "alice_ctf", "password": "SecurePass1!"})
    assert r_dup.status_code == 400

    r_reserved = client.post("/register", json={"username": LEGACY_EMPLOYEE_USERNAME, "password": "SecurePass1!"})
    assert r_reserved.status_code == 400


def test_02_login_sets_dual_cookies(client):
    resp = _register_and_login(client, "bob_ctf", "SecurePass2!")
    set_cookies = resp.headers.getlist("Set-Cookie")
    joined = "\n".join(set_cookies)
    assert "NX-AUTH=" in joined
    assert "NX-LEGACY=" in joined


def test_03_modern_session_authentication_works(client):
    _register_and_login(client, "carol_ctf", "SecurePass3!")
    diag = client.get("/session/status?format=json").get_json()
    assert diag["session_status"] == "authenticated"
    assert diag["modern_auth"]["active"] is True
    assert "NX-AUTH" in diag["auth_mechanism"]
    assert diag["identity"]["username"] == "carol_ctf"
    assert diag["identity"]["role"] == "user"


def test_04_legacy_employee_fixture_exists(app_instance):
    with db_session(app_instance.config["DATABASE_PATH"]) as conn:
        row = conn.execute(
            """
            SELECT u.username, u.role, m.is_active AS mod_active, l.is_active AS leg_active, l.token
            FROM users u
            JOIN modern_sessions m ON m.user_id = u.id
            JOIN legacy_sessions l ON l.user_id = u.id
            WHERE u.username = ?
            """,
            (LEGACY_EMPLOYEE_USERNAME,),
        ).fetchone()
    assert row is not None
    assert row["role"] == "employee"
    assert row["mod_active"] == 0
    assert row["leg_active"] == 1
    assert row["token"].startswith("nxl_")


def test_05_modern_auth_takes_precedence_over_legacy(app_instance, client):
    _register_and_login(client, "dave_ctf", "SecurePass4!")
    with db_session(app_instance.config["DATABASE_PATH"]) as conn:
        emp_token = conn.execute(
            """
            SELECT l.token FROM legacy_sessions l
            JOIN users u ON u.id = l.user_id
            WHERE u.username = ? AND l.is_active = 1
            """,
            (LEGACY_EMPLOYEE_USERNAME,),
        ).fetchone()["token"]

    # Even if NX-LEGACY is swapped while NX-AUTH is valid, NX-AUTH wins
    client.set_cookie("NX-LEGACY", emp_token, domain="localhost")
    diag = client.get("/session/status?format=json").get_json()
    assert "NX-AUTH" in diag["auth_mechanism"]
    assert diag["identity"]["username"] == "dave_ctf"
    assert diag["identity"]["role"] == "user"


def test_06_and_07_logout_invalidates_modern_but_leaves_legacy_active(app_instance, client):
    _register_and_login(client, "erin_ctf", "SecurePass5!")
    r_out = client.post("/session/logout", headers={"Accept": "application/json"})
    assert r_out.status_code == 200
    assert r_out.get_json()["modern_session_invalidated"] is True

    with db_session(app_instance.config["DATABASE_PATH"]) as conn:
        mod_active = conn.execute(
            """
            SELECT m.is_active FROM modern_sessions m
            JOIN users u ON u.id = m.user_id
            WHERE u.username = 'erin_ctf'
            """
        ).fetchone()["is_active"]
        leg_active = conn.execute(
            """
            SELECT l.is_active FROM legacy_sessions l
            JOIN users u ON u.id = l.user_id
            WHERE u.username = 'erin_ctf'
            """
        ).fetchone()["is_active"]

    assert mod_active == 0
    assert leg_active == 1


def test_08_legacy_fallback_works_after_logout(client):
    _register_and_login(client, "frank_ctf", "SecurePass6!")
    client.post("/session/logout", headers={"Accept": "application/json"})

    diag = client.get("/session/status?format=json").get_json()
    assert diag["session_status"] == "authenticated"
    assert diag["modern_auth"]["active"] is False
    assert diag["legacy_compat"]["active"] is True
    assert "NX-LEGACY" in diag["auth_mechanism"]
    assert diag["identity"]["username"] == "frank_ctf"


def test_09_ordinary_users_cannot_access_archive(client):
    # Unauthenticated
    assert client.get("/employee/archive").status_code == 401
    assert client.get("/api/archive/records").status_code == 401

    # Authenticated as standard user
    _register_and_login(client, "grace_ctf", "SecurePass7!")
    assert client.get("/employee/archive").status_code == 403
    r_api = client.get("/api/archive/records")
    assert r_api.status_code == 403
    assert "flag" not in r_api.get_json()


def test_10_and_11_intended_path_grants_archive_access_and_flag(app_instance, client):
    _register_and_login(client, "heidi_ctf", "SecurePass8!")

    # Discover legacy employee token via Cookie Inspector (authenticated)
    inspector_html = client.get("/cookie-inspector").get_data(as_text=True)
    assert LEGACY_EMPLOYEE_USERNAME in inspector_html

    with db_session(app_instance.config["DATABASE_PATH"]) as conn:
        emp_token = conn.execute(
            """
            SELECT l.token FROM legacy_sessions l
            JOIN users u ON u.id = l.user_id
            WHERE u.username = ? AND l.is_active = 1
            """,
            (LEGACY_EMPLOYEE_USERNAME,),
        ).fetchone()["token"]
    assert emp_token in inspector_html

    # Logout to revoke/clear NX-AUTH, then supply employee NX-LEGACY
    client.post("/session/logout", headers={"Accept": "application/json"})
    client.set_cookie("NX-LEGACY", emp_token, domain="localhost")

    r_page = client.get("/employee/archive")
    assert r_page.status_code == 200

    r_api = client.get("/api/archive/records")
    assert r_api.status_code == 200
    body = r_api.get_json()
    assert body["status"] == "success"
    assert body["classification"] == "RESTRICTED"
    assert body["flag"] == app_instance.config["CTF_FLAG"]


def test_12_flag_not_leaked_in_public_or_diagnostic_endpoints(app_instance, client):
    flag = app_instance.config["CTF_FLAG"]
    for path in ["/", "/register", "/login", "/session/status", "/session/status?format=json", "/health"]:
        resp = client.get(path)
        assert flag not in resp.get_data(as_text=True)

    _register_and_login(client, "ivan_ctf", "SecurePass9!")
    for path in ["/dashboard", "/cookie-inspector", "/session/status", "/session/status?format=json"]:
        resp = client.get(path)
        assert flag not in resp.get_data(as_text=True)


def test_13_different_instances_use_different_secrets():
    fd1, db1 = tempfile.mkstemp(suffix=".db")
    fd2, db2 = tempfile.mkstemp(suffix=".db")
    os.close(fd1)
    os.close(fd2)
    try:
        app1 = create_app({"TESTING": True, "DATABASE_PATH": db1})
        app2 = create_app({"TESTING": True, "DATABASE_PATH": db2})
        assert app1.config["SECRET_KEY"] != app2.config["SECRET_KEY"]

        with db_session(db1) as c1, db_session(db2) as c2:
            t1 = c1.execute("SELECT token FROM legacy_sessions LIMIT 1").fetchone()["token"]
            t2 = c2.execute("SELECT token FROM legacy_sessions LIMIT 1").fetchone()["token"]
        assert t1 != t2
    finally:
        for p in (db1, db2):
            if os.path.exists(p):
                os.remove(p)
