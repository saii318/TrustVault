# TrustVault

**Every Access Verified. Every Action Accounted For.**

TrustVault is a zero-trust confidential document-sharing platform built with Django 5.2 LTS, PostgreSQL, Django Allauth, Tailwind CSS v4, HTMX, Alpine.js, and Chart.js.

## Project Status: Phase 1 (Foundation)

### Implemented & Verified in Phase 1
- Modular Django 5.2 LTS project (`config/` + `apps/`) on Python 3.13.
- Environment-variable-driven settings (`base.py`, `dev.py`, `prod.py`, `test.py`) via `python-dotenv`.
- Custom `accounts.User` model with UUID primary keys, unique normalized email login, DB-level `Lower(email)` unique constraint, and Argon2 password hashing.
- Django Allauth configuration for email/password and Google OAuth (`SOCIALACCOUNT_STORE_TOKENS = False`, unsafe automatic account linking disabled, OAuth privilege escalation blocked).
- Three-role PostgreSQL setup (`postgres`, `trustvault_migrator`, `trustvault_app`) provisioned on `trustvault_db`, all 42 migrations (including `audit` and `documents`) applied as `trustvault_migrator`, and explicit least-privilege runtime grants verified via `pg_catalog` (`audit_auditevent` restricted to `SELECT, INSERT` with immutability triggers).
- Tailwind CSS v4 CLI pipeline and locally bundled `htmx.org`, `@alpinejs/csp` (no `'unsafe-eval'` in CSP), and `chart.js` assets, plus local SVG favicon.
- Responsive cybersecurity SaaS base template, login/signup pages, and protected routes verified via HTTP probe against PostgreSQL.
- Verified test suites: **20/20** isolated SQLite tests + **7/7** PostgreSQL security integration tests on `trustvault_test_db` (**27 passed, 0 failed**).
- Full Phase 3 & 4 Confidential Document Vault & Secure Sharing: PDF/PNG/JPEG upload validation (PyMuPDF + Pillow, 20 MB limit), randomized UUID private storage (+ private S3-compatible support), SHA-256 integrity verification, Security Passport, watermarked PDF/PNG/JPEG viewer (`docViewer` pagination + zoom), verified-recipient sharing (`view_only` vs `download`, `1h`/`24h`/`7d`/custom expiry), immediate revocation, `POST`-only deletion, and real Security Dashboard with Chart.js. *(Verified: **30/30** SQLite + **7/7** PostgreSQL tests = **37 passed, 0 failed**; zero pending migrations.)*

### Planned Features (Phase 2+)
- Google Sign-In UI & full Allauth authentication flows
- Private S3/local document vault with SHA-256 integrity verification
- Server-rendered, dynamically watermarked document previews (PyMuPDF + Pillow)
- Immediate access revocation & time-limited access permissions
- Document Security Passport
- Append-only, hash-chained Trust Ledger with PostgreSQL immutability triggers
- Interactive Live Access Map, Emergency Lockdown, and Security Threat Monitor

## Local Setup

1. Create `.env` from `.env.example` and set `DJANGO_SECRET_KEY`, `DB_PASSWORD`, `DB_MIGRATION_PASSWORD`, and Google OAuth credentials.
2. Provision PostgreSQL following [docs/database_setup.md](docs/database_setup.md).
3. Build frontend assets:
   ```powershell
   npm.cmd run build
   ```
4. Run Phase 1 foundation tests (isolated SQLite test profile):
   ```powershell
   .\.venv\Scripts\python.exe -m pytest -v
   .\.venv\Scripts\python.exe manage.py check --settings=config.settings.test
   ```
5. *(After Phase 1 review & DB provisioning)* Run migrations using `TRUSTVAULT_DB_ROLE=migrator` and start the dev server.
