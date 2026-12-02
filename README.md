# COOKIE AFTERLIFE — COOKIES CTF

> *"Some cookies never die. Some should never have survived."*

- **Competition:** COOKIES CTF
- **Challenge Name:** COOKIE AFTERLIFE
- **Category:** Web Exploitation
- **Difficulty:** Medium (400 pts)
- **Flag Format:** `COOKIES{...}`
- **Target Application:** COOKIE LABS — CookieVault v2.4.1

---

## Storyline

COOKIE LABS recently upgraded **CookieVault**, its enterprise authentication platform, introducing modern `NX-AUTH` sessions while retaining `NX-LEGACY` compatibility cookies for backward compatibility. During the migration, the logout handler was updated to revoke `NX-AUTH`, but it failed to invalidate `NX-LEGACY` — and when `NX-AUTH` is absent or revoked, the backend falls back to `NX-LEGACY`.

Participants act as external security researchers auditing CookieVault to uncover the session-invalidation flaw, leverage the surviving legacy employee session, and retrieve the flag from the restricted **Cookie Archives**.

---

## Project Structure

```text
cookie-afterlife/
├── backend/
│   ├── __init__.py
│   ├── app.py              # Flask app factory, security headers, error handlers
│   ├── auth.py             # Dual-cookie auth, password hashing, vulnerable fallback
│   ├── config.py           # Environment-driven configuration
│   └── routes.py           # Web pages and API endpoints
├── database/
│   ├── __init__.py
│   ├── db.py               # SQLite schema and parameterized DB helpers
│   └── seed.py             # Legacy employee fixture & archive records seeder
├── frontend/
│   ├── static/
│   │   ├── css/style.css   # Dark black & neon purple glassmorphism theme
│   │   └── js/app.js       # Client-side diagnostics & archive loader
│   └── templates/          # Jinja2 templates for all pages
├── organizer/
│   └── manage.py           # Private organizer CLI (health, reseed, reset, verify)
├── tests/
│   └── test_challenge.py   # Automated pytest suite
├── .dockerignore
├── .env.example
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
└── README.md
```

---

## Installation & Local Deployment

### Option 1: Docker Compose (Recommended)

```bash
cd cookie-afterlife
cp .env.example .env
docker compose up --build -d
```

The application will be available at `http://localhost:5000`.

### Option 2: Local Python Environment

```bash
cd cookie-afterlife
python -m venv .venv
source .venv/bin/activate   # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m backend.app
```

---

## Flag & Environment Configuration

Organizers can set the flag without modifying any source code:

1. Copy `.env.example` to `.env` (or export environment variables directly).
2. Set `CTF_FLAG`:
   ```env
   CTF_FLAG=COOKIES{your_custom_flag_here}
   ```
3. Restart the container:
   ```bash
   docker compose up --build -d
   ```

Other environment variables:
- `PORT` (default `5000`)
- `FLASK_DEBUG` (must remain `0` in production)
- `COOKIE_SECURE` (`1` when serving over HTTPS, `0` for local HTTP)
- `SECRET_KEY` (optional; if omitted, a unique per-instance secret is generated and persisted per DB instance)
- `DATABASE_PATH` (default `./data/cookievault.db` or `/app/data/cookievault.db` in Docker)

---

## Challenge Testing

Run the automated test suite with `pytest`:

```bash
pytest -v
```

Inside Docker:

```bash
docker compose exec cookie-afterlife pytest -v
```

---

## Organizer Verification & Maintenance

Use the private organizer CLI (`organizer/manage.py`), which is never exposed over HTTP:

```bash
# Check application and SQLite health
python organizer/manage.py health

# Run end-to-end exploit verification and confirm CTF_FLAG retrieval
python organizer/manage.py verify

# Re-ensure seeded fixtures exist
python organizer/manage.py reseed

# Wipe runtime user/session data and re-seed fresh fixtures
python organizer/manage.py reset
```

---

## Production Deployment Notes

- Run behind a TLS-terminating reverse proxy (Nginx / Caddy / Traefik) and set `COOKIE_SECURE=1`.
- Keep `FLASK_DEBUG=0`.
- Each challenge instance generates its own per-instance `SECRET_KEY` and per-instance random `NX-LEGACY` employee fixture token.
- To reset an instance between CTF waves, run `python organizer/manage.py reset` or recreate the `cookievault_data` volume.
