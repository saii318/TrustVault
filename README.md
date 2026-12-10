# TrustVault

**Every Access Verified. Every Action Accounted For.**

TrustVault is a zero-trust confidential document-sharing platform built with Django 5.2 LTS, PostgreSQL, Django Allauth, Tailwind CSS v4, HTMX, Alpine.js (CSP), Chart.js, PyMuPDF, and Pillow.

## Project Status

- **Phases 1–6**: Implemented and verified (**40/40** SQLite tests + **9/9** PostgreSQL tests on `trustvault_test_db` = **49 passed, 0 failed**; `manage.py check --deploy --settings=config.settings.prod`: 0 issues).
- **Phase 7 (Production Deployment Ready)**: Configured for Render (`render.yaml`, `build.sh`), Render PostgreSQL (three-role least-privilege separation + SSL), Supabase Private S3 storage (`USE_S3_PRIVATE_STORAGE=True`), Upstash Redis (`REDIS_URL`), SMTP email verification, and Google OAuth.

## Implemented & Verified Security Architecture (G1–G5)

- **G1 — Centralized Server-Side Authorization**: Every metadata, viewer, page-render, download, sharing, revocation, and ledger endpoint enforces server-side ownership/grant, lifecycle, and email-verification checks.
- **G2 — Immediate Access Revocation & Emergency Lockdown**: Revoking a grant or triggering `LOCKDOWN` atomically blocks subsequent metadata, rendered-page, and download requests.
- **G3 — View-Only vs. Download Separation**: View-only recipients receive server-rendered, dynamically watermarked PNG pages (PyMuPDF + Pillow) and are blocked from original file bytes.
- **G4 — Owner/Admin-Only Management**: Only document owners (or explicitly authorized administrators) can share, revoke, lock down, or delete documents.
- **G5 — Tamper-Evident Trust Ledger**: Single-`INSERT`, SHA-256 hash-chained `audit_auditevent` serialized via PostgreSQL `pg_advisory_xact_lock`, protected by immutability triggers and `SELECT`/`INSERT`-only runtime grants for `trustvault_app`.
- **Additional Features**: Email/password + Argon2 + Google OAuth (no unsafe auto-linking), Private Local/Supabase S3 storage (`PermissionError` on `.url()`), Document Security Passport, Live Access Map (SVG + table), rule-based Threat Monitor, 3-chart Security Analytics Dashboard, and Light/Dark appearance modes (Dark default).

## Documentation

- [docs/database_setup.md](docs/database_setup.md) — Three-role PostgreSQL provisioning (`postgres`, `trustvault_migrator`, `trustvault_app`).
- [docs/production_deployment.md](docs/production_deployment.md) — Render, Supabase S3, Upstash Redis, SMTP email, and Google OAuth deployment guide.
- [THREATS.md](THREATS.md) — Threat model and verified security controls.
- [PROMPTS.md](PROMPTS.md) — Genuine engineering decisions, AI defect corrections, and verification log.

## Local Setup

1. Create `.env` from `.env.example` and set `DJANGO_SECRET_KEY`, `DB_PASSWORD`, `DB_MIGRATION_PASSWORD`, and Google OAuth credentials.
2. Provision PostgreSQL following [docs/database_setup.md](docs/database_setup.md).
3. Build frontend assets:
   ```powershell
   npm.cmd run build
   ```
4. Run tests:
   ```powershell
   .\.venv\Scripts\python.exe -m pytest -m "not postgres" -v
   $env:RUN_POSTGRES_TESTS="1"; $env:PG_TEST_DB_NAME="trustvault_test_db"; .\.venv\Scripts\python.exe -m pytest -m postgres --ds=config.settings.pg_test --reuse-db -v
   ```
5. Run migrations as `TRUSTVAULT_DB_ROLE=migrator`, then start the dev server as `runtime`:
   ```powershell
   .\.venv\Scripts\python.exe manage.py runserver --settings=config.settings.dev
   ```
