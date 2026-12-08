# TrustVault Engineering & AI Prompt Log (`PROMPTS.md`)

This file records major engineering prompts, architectural decisions, genuine AI/tooling issues encountered, corrections applied, and verification results.

## Phase 1 — Project Foundation

### Key Prompt & Requirements Summary
- Establish a modular Django 5.2 LTS single-domain architecture on Python 3.13.
- Configure three-role PostgreSQL privilege separation (`postgres`, `trustvault_migrator`, `trustvault_app`) without running migrations before review.
- Create custom `accounts.User` model (`UUIDField` PK, normalized unique email, Argon2 hashing) and Django Allauth configuration (Google OAuth via env vars, unsafe auto-linking disabled).
- Initialize Tailwind CSS v4 CLI via `npm.cmd` and locally bundle `htmx.org`, `alpinejs`, and `chart.js` (no external CDNs).
- Build TrustVault cybersecurity SaaS base template and foundation tests.

### Architectural Decisions Recorded
1. **Split Settings (`config/settings/`)**: Separated `base.py`, `dev.py`, `prod.py`, and `test.py`. `base.py` defaults `DEBUG = False` and switches DB credentials via `TRUSTVAULT_DB_ROLE` (`runtime` -> `trustvault_app`, `migrator` -> `trustvault_migrator`).
2. **Custom User Model First**: Anchored `AUTH_USER_MODEL = "accounts.User"` with `UUIDField` PK and `USERNAME_FIELD = "email"` before any `makemigrations` or `migrate`.
3. **Local Vendor Bundling**: Copied pinned `htmx.min.js`, `alpine.min.js`, and `chart.umd.min.js` from `node_modules` into `static/vendor/` via `npm.cmd run vendor:sync` to eliminate external CDN dependencies and support strict CSP.

### Issues & Corrections Encountered
1. **PowerShell `npm.ps1` ExecutionPolicy Block**: `npm` is blocked by Windows PowerShell script execution policy. **Correction**: Used `npm.cmd` for all npm commands.
2. **Sandbox Network Restriction for Package Managers**: `pip install` and `npm.cmd install` could not resolve external registries inside the network-isolated sandbox. **Correction**: Re-ran package installation outside the sandbox while keeping build and test commands sandboxed.
3. **`pip` Backtracking on `django-allauth[socialaccount]`**: Unconstrained `pip install` backtracked across many historical `django-allauth` versions and timed out fetching an old tarball. **Correction**: Added explicit `django-allauth[socialaccount]>=65.0` constraint, which resolved cleanly to `django-allauth==65.23.1`.
4. **Initial `pytest` Migration Graph Error (`accounts`)**:
   - **Planning Oversight & Error Output**: Running `pytest` without `--no-migrations` failed with `2 passed, 4 errors` (`ValueError: Dependency on app with no migrations: accounts`) because `django.contrib.admin` depends on `('accounts', '__first__')` while Phase 1 initially avoided generating `0001_initial.py` alongside deferring database migration execution. Using `--no-migrations` bypassed the migration graph rather than fixing the missing initial migration file.
   - **Correction**: Reviewed `apps/accounts/models.py` (`User` and `UserManager`), generated `apps/accounts/migrations/0001_initial.py` via `.\.venv\Scripts\python.exe manage.py makemigrations accounts --settings=config.settings.test` (without applying migrations to PostgreSQL), verified the generated migration creates `accounts.User` with UUID PK and normalized unique email, and allowed `pytest` to apply migrations to its isolated SQLite test database.
   - **Verified Retest Results**: `manage.py check --settings=config.settings.test` reported `System check identified no issues (0 silenced).`, and `.\.venv\Scripts\python.exe -m pytest -v` passed all **6/6** tests (`6 passed, 1 warning in 1.40s`).
5. **WhiteNoise Staticfiles Warning & DB-Level Case-Insensitive Email Constraint**:
   - **Staticfiles Warning**: Running `collectstatic --noinput --settings=config.settings.test` created `staticfiles/` (excluded from Git), eliminating the `UserWarning: No directory at: D:\sainath\TrustVault\staticfiles\`.
   - **DB-Level Case-Insensitive Email Uniqueness**: Added `models.UniqueConstraint(Lower("email"), name="accounts_user_email_ci_unique")` in `apps/accounts/models.py` (`0002_user_accounts_user_email_ci_unique.py`) so `bulk_create` or raw SQL bypassing `User.save()` cannot insert case-variant duplicate emails.
   - **PostgreSQL Provisioning Hardening**: Removed broad `ALTER DEFAULT PRIVILEGES ... GRANT SELECT, INSERT, UPDATE, DELETE` from `scripts/provision_db.sql` so future append-only audit tables never inherit mutable rights; added `tests/test_postgres_integration.py` for isolated PostgreSQL verification.
   - **Verified Final Phase 1 Results**: `7 passed, 3 skipped in 1.41s` (0 warnings; the 3 skipped tests are the live PostgreSQL integration tests gated on `RUN_POSTGRES_TESTS=1`).
6. **Phase 1 Security Review Corrections (Blanket Grants, Destructive Commands, CSP `'unsafe-eval'`)**:
   - **AI Security Mistakes Identified**:
     1. Suggested blanket `GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO trustvault_app`, which would grant runtime write access to `django_migrations` and risk over-privileging future append-only audit tables.
     2. Suggested running `DROP TABLE accounts_user;` / `ALTER TABLE accounts_user` directly against `trustvault_db` as a permission verification command.
     3. Included `'unsafe-eval'` in `Content-Security-Policy` `script-src` to accommodate standard `alpinejs`.
   - **Corrections Applied**:
     1. Replaced `ALL TABLES` in `scripts/provision_db.sql` and `docs/database_setup.md` with explicit per-table and per-sequence grants for Phase 1 runtime tables only, omitting `django_migrations` and avoiding broad `ALTER DEFAULT PRIVILEGES`.
     2. Replaced destructive `trustvault_db` test commands with read-only PostgreSQL catalog queries (`pg_roles`, `pg_auth_members`, `pg_database`, `pg_namespace`, `pg_tables`, `information_schema.role_table_grants`) and isolated destructive DDL checks to a disposable `_disposable_priv_probe` table inside `trustvault_test_db` in `tests/test_postgres_integration.py`.
     3. Documented keeping `DB_MIGRATION_USER`/`DB_MIGRATION_PASSWORD` out of the production runtime environment in `.env.example` and `docs/database_setup.md`.
     4. Replaced `alpinejs` with `@alpinejs/csp`, registered `Alpine.data("vaultLayout", ...)` in `static/js/app.js`, updated `templates/base.html`, and removed `'unsafe-eval'` from `apps/core/middleware.py`.
   - **Verified Retest Results**: Rebuilt assets (`npm.cmd run build`), ran `collectstatic --noinput --settings=config.settings.test`, `manage.py check --settings=config.settings.test` (`0 silenced`), and `pytest -v` (`7 passed, 3 skipped` with `'unsafe-eval'` assertion verified).
7. **PostgreSQL Migration Application, Privilege Tightening & `django_migrations` `SELECT` Discovery**:
   - **Tightening**: Added `SOCIALACCOUNT_STORE_TOKENS = False` in `config/settings/base.py` so OAuth tokens are never stored; restricted `accounts_user_groups`, `accounts_user_user_permissions`, and `socialaccount_socialtoken` to `SELECT` only for `trustvault_app`.
   - **Migration & Grants**: Applied all 37 Django/Allauth/accounts migrations to `trustvault_db` using `trustvault_migrator`, verified all 17 tables are owned by `trustvault_migrator`, reset `TRUSTVAULT_DB_ROLE` to `runtime`, and applied explicit per-table grants.
   - **Runtime `runserver` Error & Fix**: Starting `runserver --settings=config.settings.dev` as `trustvault_app` initially failed with `psycopg.errors.InsufficientPrivilege: permission denied for table django_migrations` during `check_migrations()`. **Correction**: Granted read-only `SELECT` (no `INSERT`/`UPDATE`/`DELETE`) on `django_migrations` to `trustvault_app`.
   - **Verified Local Server Probe**: `runserver --settings=config.settings.dev --noreload` started cleanly as `trustvault_app` against PostgreSQL `trustvault_db`; HTTP probes to `/`, `/health/`, `/static/css/app.css`, `/static/vendor/htmx.min.js`, `/static/js/app.js`, and `/static/vendor/alpine.min.js` all returned `200` with strict CSP (`script-src 'self'`).
   - **Test Suite Status**: `pytest -v` reported `7 passed, 3 skipped in 1.90s`; `trustvault_test_db` does not exist yet (requires `postgres` superuser action), so the 3 PostgreSQL integration tests remain skipped.
8. **Final Phase 1 Verification (`trustvault_test_db`, Favicon 404 Fix, Strict DB Allowlist)**:
   - **Browser 404 Fix**: Added locally hosted `static/img/favicon.svg`, linked in `templates/base.html`, and routed `/favicon.ico` in `apps/core/urls.py` (CSP `img-src 'self' data:` compliant).
   - **Strict Test DB Allowlist**: Updated `config/settings/pg_test.py` and `tests/test_postgres_integration.py` to explicitly allowlist ONLY `trustvault_test_db` (`ALLOWED_PG_TEST_DB = "trustvault_test_db"`) before any migration, connection, or DDL operation.
   - **Verified Test Results**: `pytest -m "not postgres" -v` (`7 passed`), `pytest -m postgres --ds=config.settings.pg_test --reuse-db -v` (`3 passed`), combined **10 passed, 0 failed**.
9. **Audit INSERT/UPDATE Conflict, Concurrency & Access Control Corrections (PROMPT 01-H)**:
   - **Genuine Defects Identified**:
     1. `apps/audit/services.py` created `AuditEvent` and then called `event.save(update_fields=["event_hash"])`, which conflicts with PostgreSQL's `audit_auditevent_no_update` trigger.
     2. `AuditEvent.created_at` used `auto_now_add=True`, preventing pre-insert canonical timestamp generation; `AuditEvent.actor` used `on_delete=models.SET_NULL`, which would attempt an `UPDATE` on user deletion.
     3. `select_for_update()` on the latest row could not serialize concurrent appends on an empty ledger.
     4. `_client_ip()` trusted arbitrary `HTTP_X_FORWARDED_FOR` headers, and `audit_log_view` blocked document owners while only verifying the first 500 events.
   - **Corrections Applied**:
     1. Generated `id`, `chain_index`, `created_at` (`default=timezone.now`), and `event_hash` before a single `event.save(force_insert=True)` (`INSERT`-only); changed `actor` to `on_delete=models.DO_NOTHING, db_constraint=False` (`0003_alter_auditevent_options_auditevent_chain_index_and_more.py`).
     2. Added PostgreSQL `pg_advisory_xact_lock(7283910451234567)` and deterministic `chain_index` ordering.
     3. Restricted `_client_ip()` to `REMOTE_ADDR` unless `TRUST_X_FORWARDED_FOR=True` from `TRUSTED_PROXY_IPS`.
     4. Updated `audit_log_view` to allow admins global access (with full-chain `verify_audit_chain(limit=None)`) and document owners access to their own document events only.
   - **Verified Retest Results**:
     - SQLite suite (`pytest -m "not postgres" -v`): **11 passed, 0 failed** (in `1.97s`).
     - PostgreSQL suite (`trustvault_test_db`, `pytest -m postgres --ds=config.settings.pg_test --reuse-db -v`): **6 passed, 0 failed** (in `1.38s`), verifying `SELECT/INSERT`-only grants, `UPDATE`/`DELETE`/`TRUNCATE` rejection, 4-thread concurrent appends with zero chain forks, owner/admin scoping, and `Collector` user-deletion safety.
10. **Main Database Migration, Runtime Verification & First Git Checkpoint (PROMPT 01-I)**:
   - Created pre-migration `pg_dump` backup outside the repository (`trustvault_db_pre_audit_backup.sql`, 47,976 bytes), confirmed zero legacy audit rows, applied `audit.0001`–`0003` and `documents.0001`–`0002` to `trustvault_db` as `trustvault_migrator`, and applied explicit least-privilege grants (`audit_auditevent`: `SELECT, INSERT` only).
   - Verified `manage.py check --settings=config.settings.dev`, `manage.py migrate --check --settings=config.settings.dev`, `/`, `/health/`, `/accounts/login/`, `/accounts/signup/`, unauthenticated 302 redirects on `/vault/` and `/security/ledger/`, and `/favicon.ico` + static assets as `trustvault_app`.
   - Reran both test suites: **11 passed** (SQLite) + **6 passed** (PostgreSQL `trustvault_test_db`) = **17 passed, 0 failed**.
11. **Phase 2A — Production-Oriented Authentication & Identity Management (PROMPT 02-A)**:
   - **Allauth 65.x Defect Caught by Tests**: With `ACCOUNT_SIGNUP_FIELDS = ["email*"]` and default `ACCOUNT_LOGIN_BY_CODE_ENABLED`, Allauth 65.23.1 defaulted to passwordless/code-based flows (5 initial test failures redirecting to `/accounts/login/code/confirm/`). **Correction**: Set `ACCOUNT_SIGNUP_FIELDS = ["email*", "password1*", "password2*"]` and `ACCOUNT_LOGIN_BY_CODE_ENABLED = False` in `config/settings/base.py`.
   - **Implemented**: `TrustVaultSignupForm` (`full_name`), `TrustVaultAccountAdapter` / `TrustVaultSocialAccountAdapter` (verified email required, no auto-linking, no OAuth privilege escalation), `/accounts/settings/`, `ACCOUNT_RATE_LIMITS`, `apps/audit/signals.py` (`auth.registered`, `auth.email_verified`, `auth.login_success`, `auth.google_login_success`, `auth.login_failed`, `auth.logout`, `auth.password_reset`), and 10 CSP-safe auth templates (`@alpinejs/csp` `passwordField` / `authForm`).
   - **Verified Test Results**: SQLite suite `pytest -m "not postgres" -v` (**18 passed, 0 failed** in `6.17s`); PostgreSQL suite on `trustvault_test_db` `pytest -m postgres --ds=config.settings.pg_test --reuse-db -v` (**7 passed, 0 failed** in `1.74s`); combined **25 passed, 0 failed**.
12. **Google OAuth CSP `form-action` Fix & Phase 2 UI Completion**:
   - **Google OAuth Navigation Failure**: Clicking "Continue with Google" posted `POST /accounts/google/login/ -> 302` (`Location: https://accounts.google.com/o/oauth2/v2/auth`), but the browser did not navigate. Adding `hx-boost="false"` did not resolve it. **Actual Root Cause**: `Content-Security-Policy` in `apps/core/middleware.py` set `form-action 'self';`, which blocks cross-origin `302` redirect targets from form submissions. **Correction**: Narrowly updated `form-action` to `'self' https://accounts.google.com;` and added the CSRF-protected `POST` Google button to `templates/account/signup.html`. Manual browser verification confirmed Google OAuth login and dashboard redirect succeeded (`auth.registered` + `auth.google_login_success`).
   - **Default Unstyled Logout & Remaining Allauth Pages**: Created TrustVault-styled, CSP-safe templates for `logout.html` ("End your secure session?", `hx-boost="false"`, `POST`-only), `password_change.html`, `email.html`, `socialaccount/connections.html`, `socialaccount/login_cancelled.html`, and `socialaccount/signup.html`. Removed deprecated `ACCOUNT_SIGNUP_PASSWORD_ENTER_TWICE` in favor of `ACCOUNT_SIGNUP_FIELDS = ["email*", "password1*", "password2*"]`.
   - **Verified Retest Results**: SQLite suite `pytest -m "not postgres" -v` (**20 passed, 0 failed** in `7.01s`); PostgreSQL suite on `trustvault_test_db` (**7 passed, 0 failed** in `2.48s`); combined **27 passed, 0 failed**.
13. **Phase 3 — Confidential Document Vault, Private Storage, Integrity, Authorization & Dashboard**:
   - **Extended Data Model (`0003_document_deleted_at_document_deleted_by_and_more.py`)**: Added `description`, `storage_key` (UUID-based randomized key via `document_upload_to`), `last_verified_at`, `last_integrity_ok`, `deleted_at`, `deleted_by`, and `AccessGrant.Permission.DOWNLOAD` (separating `view_only` from `download`). Applied to `trustvault_test_db` first; pending approval for `trustvault_db`.
   - **Upload & Storage Security**: Added PyMuPDF (`1 <= pages <= 500`) and Pillow (`MAX_IMAGE_PIXELS = 40_000_000`) signature/structure validation for PDF, PNG, and JPEG up to 20 MB; private filesystem + optional `S3Boto3Storage` (`default_acl="private"`, `querystring_auth=False`); orphaned-file cleanup on failed transactions.
   - **Defect Caught by Tests (`prepare_document_download`)**: Updating `last_integrity_ok=False` and logging `document.integrity_failed` inside `@transaction.atomic` before raising `ValidationError` caused Django to roll back the failure record. **Correction**: Returned `(doc, None, False)` from `prepare_document_download` and handled redirect/error messaging in `document_download_view`.
   - **UI & Dashboard**: Built drag-and-drop Vault with search/filter/sort/pagination, Security Passport with explicit integrity verification, `POST`-only deletion confirmation, and real DB-backed Security Dashboard with Chart.js 7-day upload activity.
   - **Main DB Migration & Storage Hardening**: Created timestamped `pg_dump` backup outside repo (`trustvault_db_phase3_20261207_220929.sql`, 66,782 bytes), applied `documents.0003` to `trustvault_db` as `trustvault_migrator`, overrode `.url()` on `PrivateFileSystemStorage` and `PrivateS3Storage` to raise `PermissionError` (so storage URLs can never be exposed), and verified **27 passed** (SQLite) + **7 passed** (PostgreSQL `trustvault_test_db`) = **34 passed, 0 failed**.
14. **Phase 4 — Secure Document Sharing, Centralized G1–G5 Authorization & Watermarked PDF/PNG/JPEG Viewer**:
   - **Sharing Hardening**: Enforced active, verified registered-user lookup in `create_access_grant` with anti-enumeration generic error messages, self-share blocking, per-user sharing rate limit (`20/5m`), and `1h` / `24h` / `7d` / custom / manual-revocation expiration options in `AccessGrantForm` (no DB migration required).
   - **Watermarked Viewer & Download Protection**: Extended `render_watermarked_page_png` to verify SHA-256 integrity and render personalized watermarked PNGs (`TRUSTVAULT CONFIDENTIAL | <viewer> | <UTC> | <short_id>`) for PDF, PNG, and JPEG; added CSP-safe `docViewer` (prev/next, zoom, error state) in `static/js/app.js` and `templates/documents/detail.html`; updated `prepare_document_download` to hash and stream the exact same `SpooledTemporaryFile` bytes with `Accept-Ranges: none`.
   - **Verified Test Results**: SQLite suite `pytest -m "not postgres" -v` (**30 passed, 0 failed**); PostgreSQL suite on `trustvault_test_db` (**7 passed, 0 failed**); combined **37 passed, 0 failed**.
15. **Phase 4 Targeted UI & Security Verification Pass**:
   - **Manual Browser Defects Identified**:
     1. Native `<select>` / `<option>` dropdowns (Permission, Expiration, Classification) lacked dark background/text styling, rendering white-on-light until hovered.
     2. `templates/base.html` hardcoded active background styling on `Dashboard`, keeping it highlighted across Vault, Threat Monitor, and Live Access Map.
   - **Corrections Applied**:
     1. Added `color-scheme: dark`, `#111827`/`#1E293B` backgrounds, `#F8FAFC` text, `#334155` borders, `#50E3B5` focus/checked accents, and dark calendar-icon filter in `static/src/input.css`, plus matching widget classes in `apps/documents/forms.py` and `shareForm` conditional custom-UTC display in `templates/documents/detail.html` / `static/js/app.js`.
     2. Replaced hardcoded Dashboard highlight in `templates/base.html` with dynamic `request.resolver_match` active highlighting and `aria-current="page"`.
     3. Added dual-tone shadow pass on diagonal watermark in `apps/documents/services.py` for legibility on both light and dark backgrounds.
     4. Added regression tests for expired grants, `Shared With Me` exclusion, non-owner management `POST` denial, atomic grant/revocation rollback on audit failure (SQLite + PostgreSQL), and single-active sidebar link verification.
   - **Verified Retest Results**: SQLite suite (**33 passed, 0 failed** in `7.73s`); PostgreSQL suite on `trustvault_test_db` (**8 passed, 0 failed** in `2.14s`); combined **41 passed, 0 failed**.
