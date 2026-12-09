# TrustVault Phase 7 — Manual Production Deployment Guide

This guide covers manual production deployment of TrustVault using `config.settings.prod` behind a TLS-terminating reverse proxy (Nginx, Caddy, Render, Railway, or Fly.io).

## 1. Required Environment Variables

Configure these in your production environment (never commit secrets):

- `DJANGO_SECRET_KEY`: 50+ character cryptographically random secret.
- `DJANGO_SETTINGS_MODULE=config.settings.prod`
- `DJANGO_ALLOWED_HOSTS`: Comma-separated production hostnames (e.g. `trustvault.example.com`).
- `DJANGO_CSRF_TRUSTED_ORIGINS`: Comma-separated `https://` origins (e.g. `https://trustvault.example.com`).
- `DB_NAME`, `DB_HOST`, `DB_PORT`, `DB_SSLMODE=require`
- `DB_USER` / `DB_PASSWORD`: Restricted runtime role (`trustvault_app`) — **never** superuser or table owner.
- `MIGRATION_DB_USER` / `MIGRATION_DB_PASSWORD`: Used **only** during release/migration steps, omitted from the running web container if separated.
- `REDIS_URL`: Shared Redis instance for Django cache and authentication/sharing rate limiting.
- `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`: Google OAuth 2.0 Web Application credentials.
- `USE_S3_PRIVATE_STORAGE=True`
- `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_STORAGE_BUCKET_NAME`, `AWS_S3_REGION_NAME`, `AWS_S3_ENDPOINT_URL` (for R2/MinIO/custom S3).

## 2. PostgreSQL Three-Role Setup & Migrations

1. Provision `trustvault_migrator` (database/table owner) and `trustvault_app` (runtime role with no `SUPERUSER`, `CREATEDB`, or `CREATEROLE`) following `scripts/provision_db.sql` and `docs/database_setup.md`.
2. Run migrations **only** with the migrator role:
   ```bash
   python manage.py migrate --settings=config.settings.prod
   ```
3. Apply the explicit least-privilege table grants (`SELECT`, `INSERT` only on `audit_auditevent`; no `UPDATE`/`DELETE`/`TRUNCATE`).
4. Verify no pending migrations:
   ```bash
   python manage.py migrate --check --settings=config.settings.prod
   ```

## 3. Private S3-Compatible Object Storage

1. Create a private bucket with **Block All Public Access** enabled and no public bucket policy or ACLs.
2. TrustVault sets `AWS_DEFAULT_ACL = None` and `AWS_QUERYSTRING_AUTH = False`, and blocks direct storage URL generation (`PrivateDocumentStorage.url()` raises `NotImplementedError`).
3. Ensure the IAM user/token has only object `GetObject`, `PutObject`, `DeleteObject`, and `HeadObject` on the bucket prefix—never public read or bucket policy modification rights.

## 4. Google OAuth 2.0 Callback

In Google Cloud Console -> APIs & Services -> Credentials -> Authorized redirect URIs, add:

```text
https://<your-production-domain>/accounts/google/login/callback/
```

Ensure `https://accounts.google.com` remains permitted in the `Content-Security-Policy` `form-action` directive (already configured in `config/settings/base.py`).

## 5. Static Assets & Application Server

> **Pre-Deploy Package & Settings Checklist (Render + Upstash + R2 + Email)**:
> - Add `gunicorn` and `redis` (required by `RedisCache` when `REDIS_URL` is set for Upstash) to `requirements.txt` before deploying to Render.
> - `config/settings/base.py` reads `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_HOST`, `DB_PORT`, and `DB_SSLMODE` (not `DATABASE_URL`). On Render PostgreSQL, provision a restricted runtime role (`trustvault_app`) if supported, or note that Render's default single-role database shares ownership with the connection user.
> - Configure production SMTP environment/settings (`EMAIL_HOST`, `EMAIL_PORT`, `EMAIL_HOST_USER`, `EMAIL_HOST_PASSWORD`, `EMAIL_USE_TLS`, `DEFAULT_FROM_EMAIL`) before enforcing `ACCOUNT_EMAIL_VERIFICATION=mandatory` in production.

1. Build frontend assets and collect static files:
   ```bash
   npm ci
   npm run build
   python manage.py collectstatic --noinput --settings=config.settings.prod
   ```
2. Validate production security checks before starting traffic:
   ```bash
   python manage.py check --deploy --settings=config.settings.prod
   ```
3. Start Gunicorn behind your HTTPS reverse proxy (which must forward `X-Forwarded-Proto: https`):
   ```bash
   gunicorn config.wsgi:application --bind 0.0.0.0:8000 --workers 3 --timeout 60
   ```

## 6. Post-Deploy Smoke Checks

1. `GET /health/` returns `200 OK`.
2. `http://` redirects to `https://` with HSTS headers present.
3. Anonymous `/` shows the public landing page without the workspace sidebar; Light/Dark/System theme switcher works without CSP console errors.
4. Sign in with email/password and Google OAuth, upload a PDF/PNG/JPEG, share View-Only vs Download, verify watermarked rendering, and test immediate revocation + Emergency Lockdown.
