"""Flask application factory for CookieVault (COOKIE AFTERLIFE)."""

import os
import secrets
from flask import Flask, g, jsonify, render_template, request

from backend.config import Config
from backend.routes import bp
from database.db import db_session
from database.seed import seed_database


def create_app(test_config: dict | None = None) -> Flask:
    """Create and configure the Flask application instance."""
    template_dir = os.path.join(Config.BASE_DIR, "frontend", "templates")
    static_dir = os.path.join(Config.BASE_DIR, "frontend", "static")

    app = Flask(
        __name__,
        template_folder=template_dir,
        static_folder=static_dir,
    )
    app.config.from_object(Config)

    if test_config:
        app.config.update(test_config)
        if "SECRET_KEY" not in test_config and not os.environ.get("SECRET_KEY"):
            app.config["SECRET_KEY"] = secrets.token_hex(32)

    db_path = app.config["DATABASE_PATH"]
    seed_database(db_path)

    # Ensure each instance uses its own per-instance secret if SECRET_KEY wasn't forced
    if not os.environ.get("SECRET_KEY") and not (test_config and "SECRET_KEY" in test_config):
        with db_session(db_path) as conn:
            row = conn.execute(
                "SELECT value FROM challenge_config WHERE key = ?",
                ("instance_secret",),
            ).fetchone()
            if row:
                app.config["SECRET_KEY"] = row["value"]

    app.register_blueprint(bp)

    @app.after_request
    def apply_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        return response

    @app.errorhandler(404)
    def not_found(_err):
        if request.path.startswith("/api/"):
            return jsonify({"status": "error", "error": "Resource not found."}), 404
        return (
            render_template(
                "error.html",
                auth=getattr(g, "auth", None),
                code=404,
                title="Page Not Found",
                message="The requested CookieVault resource does not exist.",
            ),
            404,
        )

    @app.errorhandler(500)
    def internal_error(_err):
        if request.path.startswith("/api/"):
            return jsonify({"status": "error", "error": "Internal server error."}), 500
        return (
            render_template(
                "error.html",
                auth=getattr(g, "auth", None),
                code=500,
                title="Internal Server Error",
                message="An unexpected error occurred in CookieVault.",
            ),
            500,
        )

    return app


app = create_app()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, debug=app.config["DEBUG"])
