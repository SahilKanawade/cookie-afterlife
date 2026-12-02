"""HTTP routes for CookieVault pages and API endpoints."""

from flask import (
    Blueprint,
    current_app,
    g,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    url_for,
)

from backend.auth import (
    authenticate_credentials,
    create_dual_sessions,
    invalidate_modern_session,
    register_user,
    resolve_request_auth,
)
from database.db import db_session
from database.seed import LEGACY_EMPLOYEE_USERNAME


bp = Blueprint("main", __name__)


def _wants_json() -> bool:
    if request.args.get("format") == "json" or request.is_json:
        return True
    best = request.accept_mimetypes.best_match(["application/json", "text/html"])
    return best == "application/json" and (
        request.accept_mimetypes["application/json"] > request.accept_mimetypes["text/html"]
    )


@bp.before_app_request
def load_auth_context():
    g.auth = resolve_request_auth(current_app.config["DATABASE_PATH"])


@bp.route("/", methods=["GET"])
def index():
    return render_template("index.html", auth=g.auth)


@bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        if g.auth.authenticated:
            return redirect(url_for("main.dashboard"))
        return render_template("register.html", auth=g.auth)

    data = request.get_json(silent=True) if request.is_json else request.form
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    ok, msg = register_user(current_app.config["DATABASE_PATH"], username, password)
    if request.is_json:
        return jsonify({"status": "success" if ok else "error", "message": msg}), (201 if ok else 400)

    if not ok:
        return render_template("register.html", auth=g.auth, error=msg, username=username), 400
    return redirect(url_for("main.login", registered="1"))


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        if g.auth.authenticated:
            return redirect(url_for("main.dashboard"))
        registered = request.args.get("registered") == "1"
        return render_template("login.html", auth=g.auth, registered=registered)

    data = request.get_json(silent=True) if request.is_json else request.form
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    user = authenticate_credentials(current_app.config["DATABASE_PATH"], username, password)
    if not user:
        msg = "Invalid username or password."
        if request.is_json:
            return jsonify({"status": "error", "message": msg}), 401
        return render_template("login.html", auth=g.auth, error=msg, username=username), 401

    modern_token, legacy_token = create_dual_sessions(
        current_app.config["DATABASE_PATH"],
        user["id"],
        current_app.config["MODERN_TTL_SECONDS"],
        current_app.config["LEGACY_TTL_SECONDS"],
    )

    if request.is_json:
        resp = make_response(
            jsonify(
                {
                    "status": "success",
                    "message": "Authenticated via CookieVault.",
                    "username": user["username"],
                }
            ),
            200,
        )
    else:
        resp = make_response(redirect(url_for("main.dashboard")))

    secure_flag = current_app.config["COOKIE_SECURE"]
    resp.set_cookie(
        current_app.config["MODERN_COOKIE_NAME"],
        modern_token,
        max_age=current_app.config["MODERN_TTL_SECONDS"],
        httponly=True,
        samesite="Lax",
        secure=secure_flag,
        path="/",
    )
    resp.set_cookie(
        current_app.config["LEGACY_COOKIE_NAME"],
        legacy_token,
        max_age=current_app.config["LEGACY_TTL_SECONDS"],
        httponly=False,
        samesite="Lax",
        secure=secure_flag,
        path="/",
    )
    return resp


@bp.route("/dashboard", methods=["GET"])
def dashboard():
    if not g.auth.authenticated:
        return redirect(url_for("main.login"))

    return render_template("dashboard.html", auth=g.auth)


@bp.route("/cookie-inspector", methods=["GET"])
def cookie_inspector():
    if not g.auth.authenticated:
        return redirect(url_for("main.login"))

    modern_name = current_app.config["MODERN_COOKIE_NAME"]
    legacy_name = current_app.config["LEGACY_COOKIE_NAME"]

    cookies_meta = [
        {
            "name": modern_name,
            "present": bool(request.cookies.get(modern_name)),
            "status": "active" if g.auth.modern_active else ("invalidated" if request.cookies.get(modern_name) else "absent"),
            "expiration": g.auth.modern_expires_at or "N/A (Session inactive)",
            "type": "Modern Session Token",
            "version": "CookieVault v2.4",
            "httponly": True,
        },
        {
            "name": legacy_name,
            "present": bool(request.cookies.get(legacy_name)),
            "status": "active" if g.auth.legacy_active else ("invalid" if request.cookies.get(legacy_name) else "absent"),
            "expiration": g.auth.legacy_expires_at or "N/A (Session inactive)",
            "type": "Legacy Compatibility Token",
            "version": "CookieVault v1.x-compat",
            "httponly": False,
        },
    ]

    # Fetch the pre-cutover migration audit entry for the seeded legacy employee
    migration_audit = None
    with db_session(current_app.config["DATABASE_PATH"]) as conn:
        row = conn.execute(
            """
            SELECT u.username, u.display_name, u.role,
                   m.is_active AS modern_active, m.logged_out_at,
                   l.token AS legacy_token, l.is_active AS legacy_active,
                   l.origin, l.expires_at
            FROM users u
            LEFT JOIN modern_sessions m ON m.user_id = u.id
            LEFT JOIN legacy_sessions l ON l.user_id = u.id
            WHERE u.username = ?
            LIMIT 1
            """,
            (LEGACY_EMPLOYEE_USERNAME,),
        ).fetchone()
        if row:
            migration_audit = dict(row)

    return render_template(
        "cookie_inspector.html",
        auth=g.auth,
        cookies_meta=cookies_meta,
        migration_audit=migration_audit,
    )


@bp.route("/session/status", methods=["GET"])
def session_status():
    payload = {
        "system": current_app.config["APP_NAME"],
        "version": current_app.config["SYSTEM_VERSION"],
        "auth_mechanism": g.auth.auth_mechanism,
        "session_status": "authenticated" if g.auth.authenticated else "unauthenticated",
        "modern_auth": {
            "cookie": current_app.config["MODERN_COOKIE_NAME"],
            "active": g.auth.modern_active,
            "expires_at": g.auth.modern_expires_at,
        },
        "legacy_compat": {
            "cookie": current_app.config["LEGACY_COOKIE_NAME"],
            "active": g.auth.legacy_active,
            "origin": g.auth.legacy_origin,
            "expires_at": g.auth.legacy_expires_at,
        },
        "logout_status": g.auth.logout_status,
        "identity": (
            {
                "username": g.auth.username,
                "display_name": g.auth.display_name,
                "role": g.auth.role,
            }
            if g.auth.authenticated
            else None
        ),
    }

    if _wants_json():
        return jsonify(payload), 200
    return render_template("session_status.html", auth=g.auth, diagnostics=payload)


@bp.route("/session/logout", methods=["POST"])
def session_logout():
    modern_name = current_app.config["MODERN_COOKIE_NAME"]
    modern_token = request.cookies.get(modern_name)

    invalidated = invalidate_modern_session(current_app.config["DATABASE_PATH"], modern_token)

    if _wants_json():
        resp = make_response(
            jsonify(
                {
                    "status": "success",
                    "message": "Modern NX-AUTH session terminated.",
                    "modern_session_invalidated": invalidated,
                }
            ),
            200,
        )
    else:
        resp = make_response(redirect(url_for("main.session_status")))

    # Intentionally only deletes NX-AUTH, leaving NX-LEGACY cookie & DB row intact
    resp.delete_cookie(modern_name, path="/")
    return resp


@bp.route("/employee/archive", methods=["GET"])
def employee_archive():
    if not g.auth.authenticated:
        return (
            render_template(
                "error.html",
                auth=g.auth,
                code=401,
                title="Authentication Required",
                message="You must authenticate with CookieVault to access the Cookie Archives.",
            ),
            401,
        )

    if g.auth.role != "employee":
        return (
            render_template(
                "error.html",
                auth=g.auth,
                code=403,
                title="Restricted — Employee Clearance Required",
                message=(
                    f"Identity '{g.auth.username}' (role: {g.auth.role}) lacks legacy employee "
                    "clearance for the Cookie Archives."
                ),
            ),
            403,
        )

    return render_template("archive.html", auth=g.auth)


@bp.route("/api/archive/records", methods=["GET"])
def api_archive_records():
    if not g.auth.authenticated:
        return jsonify({"status": "error", "error": "Authentication required."}), 401

    if g.auth.role != "employee":
        return (
            jsonify(
                {
                    "status": "error",
                    "error": "Access denied. Legacy employee clearance required.",
                    "current_role": g.auth.role,
                }
            ),
            403,
        )

    with db_session(current_app.config["DATABASE_PATH"]) as conn:
        rows = conn.execute(
            """
            SELECT record_code, title, department, classification, summary, created_at
            FROM employee_records
            ORDER BY id ASC
            """
        ).fetchall()

    return (
        jsonify(
            {
                "status": "success",
                "company": current_app.config["COMPANY_NAME"],
                "resource": "Cookie Archives",
                "classification": "RESTRICTED",
                "authenticated_as": g.auth.username,
                "auth_mechanism": g.auth.auth_mechanism,
                "records": [dict(r) for r in rows],
                "flag": current_app.config["CTF_FLAG"],
            }
        ),
        200,
    )


@bp.route("/health", methods=["GET"])
def health():
    try:
        with db_session(current_app.config["DATABASE_PATH"]) as conn:
            conn.execute("SELECT 1").fetchone()
        return (
            jsonify(
                {
                    "status": "healthy",
                    "service": current_app.config["APP_NAME"],
                    "version": current_app.config["SYSTEM_VERSION"],
                }
            ),
            200,
        )
    except Exception:
        return jsonify({"status": "unhealthy"}), 500
