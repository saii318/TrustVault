# TrustVault Phase 7 — Production Deployment Guide (Render + Supabase S3 + Upstash Redis)

This guide covers manual production deployment of TrustVault using `config.settings.prod`, `render.yaml`, and `build.sh` on Render behind TLS termination.

## 1. Required Environment Variables (Set in Render Dashboard)

Never commit secrets to Git or include `DB_MIGRATION_USER` / `DB_MIGRATION_PASSWORD` in the Render web service runtime environment.

### Core & Security
- `PYTHON_VERSION=3.13.15`
- `DJANGO_SETTINGS_MODULE=config.settings.prod`
- `DJANGO_SECRET_KEY`: 50+ character cryptographically random secret
- `DJANGO_ALLOWED_HOSTS`: e.g. `<your-service>.onrender.com`
- `DJANGO_CSRF_TRUSTED_ORIGINS`: e.g. `https://<your-service>.onrender.com`

### Render PostgreSQL (Least-Privilege Runtime Role)
- `TRUSTVAULT_DB_ROLE=runtime` (`prod.py` rejects `migrator`)
- `DB_NAME`: Cloud database name
- `DB_USER=trustvault_app` (`prod.py` rejects any other user)
- `DB_PASSWORD`: Runtime role password
- `DB_HOST`: Cloud PostgreSQL host
- `DB_PORT=5432`
- `DB_SSLMODE=require` (`prod.py` allows only `require`, `verify-ca`, or `verify-full`)

### Upstash Redis (Shared Cache & Rate Limiting)
- `REDIS_URL`: `rediss://default:<password>@<endpoint>.upstash.io:6379` (`prod.py` requires `REDIS_URL`; no silent fallback to `LocMemCache`)

### Supabase Private S3-Compatible Storage
- `USE_S3_PRIVATE_STORAGE=True` (`prod.py` rejects `False`)
- `AWS_STORAGE_BUCKET_NAME`: Private Supabase bucket name
- `AWS_S3_ENDPOINT_URL`: Supabase S3 endpoint (`https://<project-ref>.supabase.co/storage/v1/s3`)
- `AWS_S3_REGION_NAME`: Bucket region (e.g. `ap-south-1` or `us-east-1`)
- `AWS_ACCESS_KEY_ID`: Supabase S3 access key ID
- `AWS_SECRET_ACCESS_KEY`: Supabase S3 secret access key

### Production Email Verification (HTTPS API — Brevo or Resend)
Render free-tier web services should use HTTPS API delivery (`apps.core.email_backends.HttpsTransactionalEmailBackend`) rather than outbound SMTP ports.
- `ACCOUNT_EMAIL_VERIFICATION=mandatory`
- `EMAIL_API_PROVIDER=brevo` (free 300/day with a verified single sender email, no custom domain required; set `resend` if using a verified custom domain on Resend)
- `EMAIL_API_KEY`: Brevo `api-key` or Resend Bearer API key (`prod.py` requires this when verification is `mandatory`)
- `DEFAULT_FROM_EMAIL`: Verified sender address (e.g. `TrustVault <your-verified-sender@gmail.com>`)

### Google OAuth 2.0
- `GOOGLE_CLIENT_ID`: Google OAuth 2.0 Web Client ID
- `GOOGLE_CLIENT_SECRET`: Google OAuth 2.0 Web Client Secret

## 2. Cloud PostgreSQL Verification (Run Locally via Secure Prompt)

Verify Render PostgreSQL connectivity, SSL encryption, migration status, and `audit_auditevent` privileges as `trustvault_app` without storing or echoing the password:

```powershell
$pw = Read-Host -AsSecureString "Enter Render trustvault_app password"
$env:DB_PASSWORD = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($pw))
$env:DB_HOST = "<render-pg-host>"
$env:DB_NAME = "<render-pg-db>"
$env:DB_USER = "trustvault_app"
$env:DB_SSLMODE = "require"
.\.venv\Scripts\python.exe -c "import os, psycopg; conn=psycopg.connect(dbname=os.environ['DB_NAME'], user=os.environ['DB_USER'], password=os.environ['DB_PASSWORD'], host=os.environ['DB_HOST'], port=5432, sslmode='require'); cur=conn.cursor(); cur.execute('SELECT current_user, current_database(), ssl_is_used() FROM pg_stat_ssl WHERE pid = pg_backend_pid();'); print('Conn:', cur.fetchone()); cur.execute(\"SELECT privilege_type FROM information_schema.role_table_grants WHERE grantee = current_user AND table_name = 'audit_auditevent';\"); print('Audit privs:', sorted(r[0] for r in cur.fetchall())); conn.close()"
Remove-Item Env:DB_PASSWORD
```

Expected: `ssl_is_used()` is `True`, and `Audit privs` is `['INSERT', 'SELECT']` (no `UPDATE`, `DELETE`, or `TRUNCATE`).

## 3. Supabase Private S3 Architecture

- `Document.file` uses `get_private_storage()` (`apps/documents/storage.py`), which instantiates `PrivateS3Storage` when `USE_S3_PRIVATE_STORAGE=True`.
- `PrivateS3Storage` sets `default_acl = None`, `querystring_auth = False`, `file_overwrite = False`, `location = "private_documents"`, `addressing_style = "path"`, `signature_version = "s3v4"`, and raises `PermissionError` on `.url()`.
- Keep the Supabase bucket **private** (public access disabled). All uploads remain in Supabase, never Render's ephemeral disk.

## 4. Render Build, Start & Health Check

- **Build Command**: `bash ./build.sh`
  ```bash
  npm ci
  npm run build
  pip install --no-cache-dir -r requirements.txt
  python manage.py collectstatic --noinput --settings=config.settings.prod
  ```
- **Start Command** (tuned for Render 512 MB free tier):
  ```bash
  gunicorn config.wsgi:application --bind 0.0.0.0:$PORT --workers 1 --threads 2 --timeout 60 --max-requests 500 --max-requests-jitter 50
  ```
- **Health Check Path**: `/health/`
- **Migrations**: Never run migrations from the runtime web service. Run schema migrations manually from a trusted workstation using `TRUSTVAULT_DB_ROLE=migrator` and `trustvault_migrator` credentials.

## 5. Google OAuth 2.0 Production Callback

Once Render assigns your live hostname (`https://<your-service>.onrender.com`), add this exact Authorized Redirect URI in **Google Cloud Console -> APIs & Services -> Credentials**:

```text
https://<your-service>.onrender.com/accounts/google/login/callback/
```

## 6. Post-Deploy Smoke Checks

1. `GET /health/` returns `200 OK` over HTTPS with HSTS headers.
2. Public `/` renders without workspace sidebar; Light/Dark theme switcher (Dark default) works with zero CSP errors.
3. Verify email registration + HTTPS verification link, Google OAuth sign-in, PDF/PNG/JPEG upload to Supabase, View-Only watermarked preview vs Download, immediate revocation, Emergency Lockdown, and Trust Ledger verification.

## 7. Known Limitations

- **Render Free PostgreSQL Expiration**: Render free-tier PostgreSQL databases expire after 90 days unless upgraded or backed up/re-provisioned.
- **Render Free-Tier Resources**: Free web services spin down after inactivity (cold start ~30–50s) and have 512 MB RAM, so Gunicorn uses 1 worker / 2 threads with `--max-requests 500`.
- **Audit-Chain Trust Boundary**: PostgreSQL triggers and least-privilege `trustvault_app` grants prevent tampering by the web runtime, but cannot defend against a compromised database owner (`trustvault_migrator` / superuser).
