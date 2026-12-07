# TrustVault PostgreSQL Setup & Privilege Separation

TrustVault enforces strict separation between database provisioning, schema migrations, and runtime application queries:

| Role | Purpose | Privileges |
| :--- | :--- | :--- |
| `postgres` | Local administrative provisioning only | Superuser (never used by Django) |
| `trustvault_migrator` | Schema creation & Django migrations | Owns `trustvault_db` and `public` schema (`NOSUPERUSER`, `NOCREATEDB`, `NOCREATEROLE`, `NOINHERIT`) |
| `trustvault_app` | Runtime Django application queries | `USAGE` on `public` schema + explicit per-table DML grants only (`NOINHERIT`, no table ownership, no DDL, no write access to `django_migrations`) |

> **Why explicit per-table grants instead of `ALL TABLES` or `ALTER DEFAULT PRIVILEGES`?**  
> Granting `SELECT, INSERT, UPDATE, DELETE` on `ALL TABLES` or via default privileges exposes `django_migrations` and future append-only audit tables (`audit_ledger`) to mutation. Every table's privileges are granted explicitly per phase, and future audit tables will receive `SELECT` and `INSERT` only.

> **Production Credential Hygiene:**  
> Never place `DB_MIGRATION_USER` or `DB_MIGRATION_PASSWORD` in the production runtime `.env` or container environment. Inject migration credentials ephemerally only during deployment migration jobs.

---

## 1. Step-by-Step pgAdmin 4 Provisioning Instructions

1. **Open pgAdmin 4** and connect to your local PostgreSQL 19 server (`localhost:5432`) as `postgres`.
2. **Check existing roles and databases first** (open Query Tool on the `postgres` database):
   ```sql
   SELECT rolname, rolsuper, rolinherit, rolcreaterole, rolcreatedb, rolcanlogin
   FROM pg_roles
   WHERE rolname IN ('trustvault_migrator', 'trustvault_app');

   SELECT datname, pg_catalog.pg_get_userbyid(datdba) AS owner
   FROM pg_database
   WHERE datname = 'trustvault_db';
   ```
   Do **not** drop any existing roles or databases.
3. **Create the missing roles** using [scripts/provision_db.sql](file:///d:/sainath/TrustVault/scripts/provision_db.sql) with strong unique passwords (`NOSUPERUSER`, `NOCREATEDB`, `NOCREATEROLE`, `NOINHERIT`).
4. **Create `trustvault_db`** owned by `trustvault_migrator`, revoke `PUBLIC`, and grant `CONNECT` to `trustvault_migrator` and `trustvault_app`.
5. **Open a Query Tool specifically on `trustvault_db`** as `postgres` and configure `public` schema ownership/usage (`REVOKE CREATE ON SCHEMA public FROM PUBLIC; ALTER SCHEMA public OWNER TO trustvault_migrator; GRANT USAGE, CREATE ON SCHEMA public TO trustvault_migrator; GRANT USAGE ON SCHEMA public TO trustvault_app;`).

---

## 2. Post-Migration Explicit Runtime Privilege Grants (After Approval)

After running migrations as `trustvault_migrator`, connect to `trustvault_db` **as `trustvault_migrator`** and execute the explicit table and sequence grants in Step 5 of [scripts/provision_db.sql](file:///d:/sainath/TrustVault/scripts/provision_db.sql). Notice that `django_migrations` is intentionally omitted so `trustvault_app` has zero access to migration metadata.

---

## 3. Non-Destructive Catalog Verification on `trustvault_db`

Never run `DROP TABLE` or `ALTER TABLE` tests against `trustvault_db`. Verify role membership, ownership, schema permissions, database permissions, and table-level privileges using read-only PostgreSQL catalog queries on `trustvault_db`:

```sql
-- 1. Verify role flags (no superuser, no inherit, no createdb/createrole)
SELECT rolname, rolsuper, rolinherit, rolcreatedb, rolcreaterole
FROM pg_roles
WHERE rolname IN ('trustvault_migrator', 'trustvault_app');

-- 2. Verify trustvault_app is NOT a member of trustvault_migrator
SELECT r.rolname AS member, m.rolname AS parent_role
FROM pg_auth_members am
JOIN pg_roles r ON r.oid = am.member
JOIN pg_roles m ON m.oid = am.roleid
WHERE r.rolname = 'trustvault_app';

-- 3. Verify database & schema ownership and privileges
SELECT datname, pg_catalog.pg_get_userbyid(datdba) AS db_owner,
       has_database_privilege('trustvault_app', datname, 'CONNECT') AS app_can_connect,
       has_database_privilege('trustvault_app', datname, 'CREATE') AS app_can_create_db
FROM pg_database
WHERE datname = 'trustvault_db';

SELECT nspname, pg_catalog.pg_get_userbyid(nspowner) AS schema_owner,
       has_schema_privilege('trustvault_app', nspname, 'USAGE') AS app_has_usage,
       has_schema_privilege('trustvault_app', nspname, 'CREATE') AS app_has_create
FROM pg_namespace
WHERE nspname = 'public';

-- 4. Verify all application tables are owned by trustvault_migrator (never trustvault_app)
SELECT tablename, tableowner
FROM pg_tables
WHERE schemaname = 'public'
ORDER BY tablename;

-- 5. Verify explicit table privileges granted to trustvault_app (confirm django_migrations is absent)
SELECT table_name, privilege_type
FROM information_schema.role_table_grants
WHERE grantee = 'trustvault_app' AND table_schema = 'public'
ORDER BY table_name, privilege_type;
```

Destructive DDL/privilege verification (`CREATE TABLE`, `ALTER TABLE`, `DROP TABLE` against a disposable table) is performed **exclusively** in an isolated PostgreSQL test database (`trustvault_test_db`) via [tests/test_postgres_integration.py](file:///d:/sainath/TrustVault/tests/test_postgres_integration.py).

---

## 4. Isolated PostgreSQL Integration Test Database (`trustvault_test_db`)

To run `tests/test_postgres_integration.py` without touching `trustvault_db`:

1. As `postgres`, create `trustvault_test_db` owned by `trustvault_migrator` (granting `CONNECT` to `trustvault_migrator` and `trustvault_app`, `USAGE, CREATE` on `public` to `trustvault_migrator`, and `USAGE` only on `public` to `trustvault_app`).
2. Run the integration tests in PowerShell:
   ```powershell
   $env:RUN_POSTGRES_TESTS = "1"
   $env:PG_TEST_DB_NAME = "trustvault_test_db"
   .\.venv\Scripts\python.exe -m pytest -m postgres -v
   Remove-Item Env:RUN_POSTGRES_TESTS
   Remove-Item Env:PG_TEST_DB_NAME
   ```
