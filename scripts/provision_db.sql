-- TrustVault PostgreSQL Provisioning Script (Phase 1)
-- Execute manually as `postgres` (via pgAdmin 4 Query Tool or psql) AFTER
-- checking existing roles/databases and replacing placeholder passwords.
-- Never commit real passwords or execute destructive DROP commands.
--
-- Role separation:
--   1. postgres            : local administrative provisioning only
--   2. trustvault_migrator : schema creation, migrations, and table ownership
--   3. trustvault_app      : restricted runtime DML access only (no DDL, no ownership)

-- ============================================================================
-- STEP 1: Check existing roles and database (run as `postgres`)
-- ============================================================================
SELECT rolname, rolsuper, rolinherit, rolcreaterole, rolcreatedb, rolcanlogin
FROM pg_roles
WHERE rolname IN ('trustvault_migrator', 'trustvault_app');

SELECT datname, pg_catalog.pg_get_userbyid(datdba) AS owner
FROM pg_database
WHERE datname = 'trustvault_db';

-- ============================================================================
-- STEP 2: Create missing roles (only create roles not returned above)
-- ============================================================================
CREATE ROLE trustvault_migrator WITH
    LOGIN
    PASSWORD 'REPLACE_WITH_STRONG_MIGRATOR_PASSWORD'
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    NOINHERIT;

CREATE ROLE trustvault_app WITH
    LOGIN
    PASSWORD 'REPLACE_WITH_STRONG_RUNTIME_PASSWORD'
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    NOINHERIT;

-- ============================================================================
-- STEP 3: Create database owned by trustvault_migrator (if not present above)
-- ============================================================================
CREATE DATABASE trustvault_db
    OWNER trustvault_migrator
    ENCODING 'UTF8'
    TEMPLATE template0;

REVOKE ALL ON DATABASE trustvault_db FROM PUBLIC;
GRANT CONNECT ON DATABASE trustvault_db TO trustvault_migrator;
GRANT CONNECT ON DATABASE trustvault_db TO trustvault_app;

-- ============================================================================
-- STEP 4: Connect to `trustvault_db` as `postgres` before running Step 4!
-- In psql: \c trustvault_db
-- In pgAdmin 4: open a new Query Tool specifically on `trustvault_db`.
-- ============================================================================
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
ALTER SCHEMA public OWNER TO trustvault_migrator;
GRANT USAGE, CREATE ON SCHEMA public TO trustvault_migrator;
GRANT USAGE ON SCHEMA public TO trustvault_app;

-- ============================================================================
-- STEP 5: Post-Migration Explicit Least-Privilege Runtime Grants
-- Run as `trustvault_migrator` connected to `trustvault_db` AFTER `migrate`.
--
-- Security rules:
--   - NO blanket `GRANT ... ON ALL TABLES` (protects future append-only audit tables).
--   - NO `ALTER DEFAULT PRIVILEGES ... UPDATE, DELETE` (protects future audit tables).
--   - NO runtime access to `django_migrations` metadata.
-- ============================================================================
-- Core identity, session, Allauth, and document runtime-writable tables
-- (`accounts_user_groups`, `accounts_user_user_permissions`, and
-- `socialaccount_socialtoken` are excluded from runtime writes.)
-- GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
--     accounts_user,
--     django_session,
--     account_emailaddress,
--     account_emailconfirmation,
--     socialaccount_socialaccount,
--     documents_document,
--     documents_accessgrant
-- TO trustvault_app;

-- Append-only audit ledger & admin log (SELECT and INSERT ONLY; no UPDATE/DELETE/TRUNCATE)
-- REVOKE ALL ON TABLE audit_auditevent FROM PUBLIC;
-- GRANT SELECT, INSERT ON TABLE
--     audit_auditevent,
--     django_admin_log
-- TO trustvault_app;

-- Read-only Django & Allauth metadata / permission tables (no runtime writes;
-- `django_migrations` receives SELECT only so `runserver` can check migration state)
-- GRANT SELECT ON TABLE
--     accounts_user_groups,
--     accounts_user_user_permissions,
--     django_content_type,
--     django_migrations,
--     django_site,
--     auth_permission,
--     auth_group,
--     auth_group_permissions,
--     socialaccount_socialapp,
--     socialaccount_socialapp_sites,
--     socialaccount_socialtoken
-- TO trustvault_app;

-- Explicit sequence privileges for runtime-writable integer PK tables
-- GRANT USAGE, SELECT ON SEQUENCE
--     django_admin_log_id_seq,
--     account_emailaddress_id_seq,
--     account_emailconfirmation_id_seq,
--     socialaccount_socialaccount_id_seq
-- TO trustvault_app;
