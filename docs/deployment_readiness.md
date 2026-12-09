# TrustVault Production Deployment Readiness Checklist

## Verified by `manage.py check --deploy --settings=config.settings.prod` (`0 silenced`)

- **`DEBUG = False`** enforced in `config/settings/prod.py`.
- **`ALLOWED_HOSTS`** and **`DJANGO_SECRET_KEY`** required via environment variables (`ImproperlyConfigured` if unset).
- **`CSRF_TRUSTED_ORIGINS`** configurable via `DJANGO_CSRF_TRUSTED_ORIGINS`.
- **HTTPS & Secure Cookies:** `SECURE_SSL_REDIRECT = True`, `SESSION_COOKIE_SECURE = True`, `CSRF_COOKIE_SECURE = True`, `SECURE_HSTS_SECONDS = 31536000`, `SECURE_HSTS_INCLUDE_SUBDOMAINS = True`, `SECURE_HSTS_PRELOAD = True`, `SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")`.
- **Database Privilege Separation:** Runtime uses `trustvault_app` (`SELECT/INSERT` only on `audit_auditevent`); `DB_MIGRATION_USER` / `DB_MIGRATION_PASSWORD` must be omitted from production runtime env and injected only during migration jobs.
- **Private Storage:** Set `USE_S3_PRIVATE_STORAGE=True` with `AWS_STORAGE_BUCKET_NAME`, `AWS_S3_ENDPOINT_URL`, `AWS_S3_REGION_NAME`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and **enable Block All Public Access** on the S3/R2 bucket.

## Remaining Production Blockers Before Go-Live

1. **Shared Rate-Limit Cache:** Set `REDIS_URL` in production so `ACCOUNT_RATE_LIMITS`, share rate limits, and render rate limits share state across workers (defaults to `LocMemCache`).
2. **SMTP Email Backend:** Configure an SMTP/transactional email backend in production for mandatory email verification and password reset links (local dev uses console backend).
3. **Google OAuth Production Redirect URI:** Add `https://<prod-domain>/accounts/google/login/callback/` in Google Cloud Console.
4. **Reverse Proxy Trusted IPs:** Set `TRUST_X_FORWARDED_FOR=True` and `TRUSTED_PROXY_IPS` only if behind a verified proxy/load balancer.
