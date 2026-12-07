# TrustVault Authentication Security Architecture

## Implemented Controls (Phase 2A)

- **Identity Model:** UUID primary keys, normalized unique `email` (`UniqueConstraint(Lower("email"))`), `full_name` (`display_name`), Argon2 primary password hashing (`Argon2PasswordHasher`), 12-character minimum password length + Django validators.
- **Email-First & Verification:** `ACCOUNT_LOGIN_METHODS = {"email"}`, `ACCOUNT_SIGNUP_FIELDS = ["email*", "password1*", "password2*"]`, `ACCOUNT_LOGIN_BY_CODE_ENABLED = False`, `ACCOUNT_EMAIL_VERIFICATION = "mandatory"`. Unverified users and inactive/locked-down users are denied protected document access in `apps/documents/policies.py`.
- **Anti-Enumeration & Rate Limiting:** `ACCOUNT_PREVENT_ENUMERATION = True`, `ACCOUNT_RATE_LIMITS` (`login_failed: 5/5m`, `login: 10/5m`, `signup: 5/15m`, `reset_password: 5/15m`, `confirm_email: 5/15m`). *(Note: `LocMemCache` is used in local dev/test; production should configure a shared Redis cache backend.)*
- **Session & Cookie Security:** Server-side `django.contrib.sessions.backends.db`, automatic session key rotation on login, session invalidation on `POST`-only logout (`ACCOUNT_LOGOUT_ON_GET = False`), `SESSION_COOKIE_HTTPONLY = True`, `CSRF_COOKIE_HTTPONLY = True`, `SameSite = "Lax"`, `SESSION_COOKIE_SECURE = True` / `CSRF_COOKIE_SECURE = True` in `config/settings/prod.py`.
- **Audit Integration:** `apps/audit/signals.py` records single-`INSERT` hash-chained events for `auth.registered`, `auth.email_verified`, `auth.login_success`, `auth.google_login_success`, `auth.login_failed`, `auth.logout`, and `auth.password_reset` without storing passwords or tokens.
