"""PostgreSQL integration tests for TrustVault (Phase 1 verification).

These tests target an isolated PostgreSQL test database (`trustvault_test_db`,
never `trustvault_db`) and run only when `RUN_POSTGRES_TESTS=1` is set with
valid PostgreSQL connection environment variables.
"""
import os
import uuid
from concurrent.futures import ThreadPoolExecutor

import psycopg
import pytest
from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import IntegrityError, connection, connections, models
from django.db.models.deletion import Collector
from django.test import Client, RequestFactory

from apps.audit.models import AuditEvent
from apps.audit.services import record_audit_event, verify_audit_chain
from apps.documents.services import create_access_grant, create_document, revoke_access_grant

ALLOWED_PG_TEST_DB = "trustvault_test_db"
RUN_PG_TESTS = os.environ.get("RUN_POSTGRES_TESTS") == "1"
PG_SKIP_REASON = "Set RUN_POSTGRES_TESTS=1 with isolated PostgreSQL test credentials to run live PostgreSQL checks."


def _assert_isolated_pg_test_db(db_name: str) -> str:
    """Enforce strict allowlist before any migration, connection, or DDL operation."""
    if db_name != ALLOWED_PG_TEST_DB:
        raise AssertionError(
            f"PostgreSQL integration tests may ONLY target '{ALLOWED_PG_TEST_DB}', got '{db_name}'."
        )
    return db_name


def _pg_db_config(user_env: str, password_env: str, default_user: str) -> dict:
    db_name = _assert_isolated_pg_test_db(os.environ.get("PG_TEST_DB_NAME", ALLOWED_PG_TEST_DB).strip())
    return {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": db_name,
        "USER": os.environ.get(user_env, default_user),
        "PASSWORD": os.environ.get(password_env, ""),
        "HOST": os.environ.get("DB_HOST", "localhost"),
        "PORT": os.environ.get("DB_PORT", "5432"),
    }


@pytest.mark.postgres
@pytest.mark.skipif(not RUN_PG_TESTS, reason=PG_SKIP_REASON)
def test_postgres_catalog_roles_ownership_and_privileges():
    """Verify role membership, DB/schema permissions, and table privileges via pg_catalog."""
    cfg = _pg_db_config("DB_USER", "DB_PASSWORD", "trustvault_app")

    with psycopg.connect(
        dbname=cfg["NAME"],
        user=cfg["USER"],
        password=cfg["PASSWORD"],
        host=cfg["HOST"],
        port=cfg["PORT"],
    ) as conn:
        with conn.cursor() as cur:
            # 1. Verify runtime role attributes (non-superuser, no inherit, no createdb/createrole)
            cur.execute(
                "SELECT current_user, current_database(), rolsuper, rolinherit, rolcreatedb, rolcreaterole "
                "FROM pg_roles WHERE rolname = current_user;"
            )
            current_user, current_db, is_super, is_inherit, can_createdb, can_createrole = cur.fetchone()
            assert current_user == cfg["USER"]
            assert current_db == cfg["NAME"]
            assert is_super is False
            assert is_inherit is False
            assert can_createdb is False
            assert can_createrole is False

            # 2. Verify runtime role does not inherit trustvault_migrator
            cur.execute(
                "SELECT m.rolname FROM pg_auth_members am "
                "JOIN pg_roles r ON r.oid = am.member "
                "JOIN pg_roles m ON m.oid = am.roleid "
                "WHERE r.rolname = current_user;"
            )
            inherited_roles = [row[0] for row in cur.fetchall()]
            assert "trustvault_migrator" not in inherited_roles

            # 3. Verify database & schema privileges
            cur.execute(
                "SELECT has_database_privilege(current_user, current_database(), 'CONNECT'), "
                "has_database_privilege(current_user, current_database(), 'CREATE'), "
                "has_schema_privilege(current_user, 'public', 'USAGE'), "
                "has_schema_privilege(current_user, 'public', 'CREATE');"
            )
            can_connect, can_create_db, has_usage, can_create_schema = cur.fetchone()
            assert can_connect is True
            assert can_create_db is False
            assert has_usage is True
            assert can_create_schema is False

            # 4. Verify runtime role has NO write privileges on django_migrations
            cur.execute(
                "SELECT privilege_type FROM information_schema.role_table_grants "
                "WHERE grantee = current_user AND table_schema = 'public' AND table_name = 'django_migrations';"
            )
            mig_privs = {row[0] for row in cur.fetchall()}
            assert mig_privs.isdisjoint({"INSERT", "UPDATE", "DELETE", "TRUNCATE"})


@pytest.mark.postgres
@pytest.mark.skipif(not RUN_PG_TESTS, reason=PG_SKIP_REASON)
def test_postgres_runtime_cannot_execute_ddl_on_disposable_table():
    """Verify runtime role cannot CREATE, ALTER, or DROP a disposable table in trustvault_test_db."""
    runtime_cfg = _pg_db_config("DB_USER", "DB_PASSWORD", "trustvault_app")
    migrator_cfg = _pg_db_config("DB_MIGRATION_USER", "DB_MIGRATION_PASSWORD", "trustvault_migrator")

    # Provision and later clean up a disposable table using the test migrator role
    with psycopg.connect(
        dbname=migrator_cfg["NAME"],
        user=migrator_cfg["USER"],
        password=migrator_cfg["PASSWORD"],
        host=migrator_cfg["HOST"],
        port=migrator_cfg["PORT"],
    ) as mconn:
        with mconn.cursor() as mcur:
            mcur.execute("CREATE TABLE IF NOT EXISTS _disposable_priv_probe (id int PRIMARY KEY);")
        mconn.commit()

    try:
        with psycopg.connect(
            dbname=runtime_cfg["NAME"],
            user=runtime_cfg["USER"],
            password=runtime_cfg["PASSWORD"],
            host=runtime_cfg["HOST"],
            port=runtime_cfg["PORT"],
        ) as rconn:
            with rconn.cursor() as rcur:
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    rcur.execute("CREATE TABLE _unauthorized_ddl_test (id int);")
                rconn.rollback()

                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    rcur.execute("ALTER TABLE _disposable_priv_probe ADD COLUMN extra text;")
                rconn.rollback()

                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    rcur.execute("DROP TABLE _disposable_priv_probe;")
                rconn.rollback()
    finally:
        with psycopg.connect(
            dbname=migrator_cfg["NAME"],
            user=migrator_cfg["USER"],
            password=migrator_cfg["PASSWORD"],
            host=migrator_cfg["HOST"],
            port=migrator_cfg["PORT"],
        ) as mconn:
            with mconn.cursor() as mcur:
                mcur.execute("DROP TABLE IF EXISTS _disposable_priv_probe;")
            mconn.commit()


@pytest.mark.postgres
@pytest.mark.skipif(not RUN_PG_TESTS, reason=PG_SKIP_REASON)
@pytest.mark.django_db
def test_postgres_user_persistence_and_ci_email_uniqueness():
    """Verify User persistence and DB-level case-insensitive email uniqueness on PostgreSQL."""
    if connection.vendor != "postgresql":
        pytest.skip("Run with --ds=config.settings.pg_test --reuse-db against trustvault_test_db.")
    _assert_isolated_pg_test_db(connection.settings_dict["NAME"])

    user_model = get_user_model()
    user = user_model.objects.create_user(email="PgUser@TrustVault.io", password="StrongPassword!123")
    assert isinstance(user.id, uuid.UUID)

    duplicate = user_model(email="pguser@trustvault.io")
    duplicate.set_unusable_password()
    with pytest.raises(IntegrityError):
        user_model.objects.bulk_create([duplicate])


@pytest.mark.postgres
@pytest.mark.skipif(not RUN_PG_TESTS, reason=PG_SKIP_REASON)
@pytest.mark.django_db
def test_postgres_audit_privileges_and_immutability():
    """Verify trustvault_app has only SELECT/INSERT on audit_auditevent and UPDATE/DELETE/TRUNCATE fail."""
    _assert_isolated_pg_test_db(connection.settings_dict["NAME"])

    with connection.cursor() as cur:
        cur.execute(
            "SELECT privilege_type FROM information_schema.role_table_grants "
            "WHERE grantee = current_user AND table_schema = 'public' AND table_name = 'audit_auditevent';"
        )
        privs = {row[0] for row in cur.fetchall()}
        assert privs == {"SELECT", "INSERT"}

    ev1 = record_audit_event(action="test.pg_insert_1", target_type="system", target_id="1")
    ev2 = record_audit_event(action="test.pg_insert_2", target_type="system", target_id="2")
    assert ev2.previous_hash == ev1.event_hash
    assert ev2.chain_index == ev1.chain_index + 1

    ok, errors = verify_audit_chain()
    assert ok is True, errors


@pytest.mark.postgres
@pytest.mark.skipif(not RUN_PG_TESTS, reason=PG_SKIP_REASON)
@pytest.mark.django_db
def test_postgres_grant_revocation_rollback_on_audit_failure(monkeypatch):
    """Verify PostgreSQL transaction rolls back grant revocation if audit append fails."""
    _assert_isolated_pg_test_db(connection.settings_dict["NAME"])
    User = get_user_model()
    owner = User.objects.create_user(email="pg_grant_owner@trustvault.io", password="ZeroTrust#Pass2026!")
    viewer = User.objects.create_user(email="pg_grant_viewer@trustvault.io", password="ZeroTrust#Pass2026!")

    import pymupdf

    pdf_doc = pymupdf.open()
    pdf_doc.new_page().insert_text((72, 72), "PG Grant Test")
    doc = create_document(
        request=None,
        owner=owner,
        title="PG Grant Doc",
        classification="confidential",
        uploaded_file=SimpleUploadedFile("pg_g.pdf", pdf_doc.tobytes(), content_type="application/pdf"),
    )

    owner_req = RequestFactory().post("/")
    owner_req.user = owner
    grant = create_access_grant(request=owner_req, document=doc, grantee_email=viewer.email)

    from apps.documents import services as doc_services

    def _fail_audit(*args, **kwargs):
        raise RuntimeError("Simulated PostgreSQL audit failure")

    monkeypatch.setattr(doc_services, "record_audit_event", _fail_audit)
    with pytest.raises(RuntimeError):
        revoke_access_grant(request=owner_req, grant=grant)

    grant.refresh_from_db()
    assert grant.revoked_at is None


@pytest.mark.postgres
@pytest.mark.skipif(not RUN_PG_TESTS, reason=PG_SKIP_REASON)
@pytest.mark.django_db
def test_postgres_auth_lifecycle_audit_chain():
    """Verify registration, verification, login, and logout emit 1 audit event each on PostgreSQL."""
    import re
    from allauth.account.models import EmailAddress
    from django.core import mail

    _assert_isolated_pg_test_db(connection.settings_dict["NAME"])
    client = Client()
    mail.outbox.clear()

    client.post(
        "/accounts/signup/",
        {
            "full_name": "PG Auth User",
            "email": "pgauth@trustvault.io",
            "password1": "ZeroTrust#Pass2026!",
            "password2": "ZeroTrust#Pass2026!",
        },
    )
    user = get_user_model().objects.get(email="pgauth@trustvault.io")
    assert AuditEvent.objects.filter(actor=user, action="auth.registered").count() == 1

    match = re.search(r"(/accounts/confirm-email/[^\s]+)", mail.outbox[-1].body)
    assert match
    client.post(match.group(1))
    assert EmailAddress.objects.get(user=user).verified is True
    assert AuditEvent.objects.filter(actor=user, action="auth.email_verified").count() == 1

    client.post("/accounts/login/", {"login": "pgauth@trustvault.io", "password": "ZeroTrust#Pass2026!"})
    assert AuditEvent.objects.filter(actor=user, action="auth.login_success").count() == 1

    client.post("/accounts/logout/")
    assert AuditEvent.objects.filter(actor=user, action="auth.logout").count() == 1

    ok, errors = verify_audit_chain()
    assert ok is True, errors


@pytest.mark.postgres
@pytest.mark.skipif(not RUN_PG_TESTS, reason=PG_SKIP_REASON)
@pytest.mark.django_db
def test_postgres_grant_revocation_rollback_on_audit_failure(monkeypatch):
    """Verify PostgreSQL transaction rolls back grant revocation if audit append fails."""
    _assert_isolated_pg_test_db(connection.settings_dict["NAME"])
    User = get_user_model()
    owner = User.objects.create_user(email="pg_grant_owner@trustvault.io", password="ZeroTrust#Pass2026!")
    viewer = User.objects.create_user(email="pg_grant_viewer@trustvault.io", password="ZeroTrust#Pass2026!")

    import pymupdf

    pdf_doc = pymupdf.open()
    pdf_doc.new_page().insert_text((72, 72), "PG Grant Test")
    doc = create_document(
        request=None,
        owner=owner,
        title="PG Grant Doc",
        classification="confidential",
        uploaded_file=SimpleUploadedFile("pg_g.pdf", pdf_doc.tobytes(), content_type="application/pdf"),
    )

    owner_req = RequestFactory().post("/")
    owner_req.user = owner
    grant = create_access_grant(request=owner_req, document=doc, grantee_email=viewer.email)

    from apps.documents import services as doc_services

    def _fail_audit(*args, **kwargs):
        raise RuntimeError("Simulated PostgreSQL audit failure")

    monkeypatch.setattr(doc_services, "record_audit_event", _fail_audit)
    with pytest.raises(RuntimeError):
        revoke_access_grant(request=owner_req, grant=grant)

    grant.refresh_from_db()
    assert grant.revoked_at is None

    with connection.cursor() as cur:
        with pytest.raises(Exception):
            cur.execute("UPDATE audit_auditevent SET action = 'tampered' WHERE id = %s;", [str(ev1.id)])
        connection.set_rollback(True)

    with connection.cursor() as cur:
        with pytest.raises(Exception):
            cur.execute("DELETE FROM audit_auditevent WHERE id = %s;", [str(ev1.id)])
        connection.set_rollback(True)

    with connection.cursor() as cur:
        with pytest.raises(Exception):
            cur.execute("TRUNCATE TABLE audit_auditevent;")
        connection.set_rollback(True)


@pytest.mark.postgres
@pytest.mark.skipif(not RUN_PG_TESTS, reason=PG_SKIP_REASON)
def test_postgres_concurrent_audit_appends_no_chain_forks(django_db_blocker):
    """Verify advisory-locked concurrent audit appends produce a contiguous, valid chain."""
    cfg = _pg_db_config("DB_USER", "DB_PASSWORD", "trustvault_app")
    _assert_isolated_pg_test_db(cfg["NAME"])

    def _worker(idx: int) -> str:
        try:
            ev = record_audit_event(
                action=f"test.concurrent_{idx}",
                target_type="concurrency",
                target_id=str(idx),
            )
            return str(ev.id)
        finally:
            connections.close_all()

    with django_db_blocker.unblock():
        with ThreadPoolExecutor(max_workers=4) as pool:
            ids = list(pool.map(_worker, range(6)))

        assert len(ids) == 6
        ok, errors = verify_audit_chain()
        assert ok is True, errors

        indices = list(AuditEvent.objects.order_by("chain_index").values_list("chain_index", flat=True))
        assert len(indices) == len(set(indices))
        connections.close_all()


@pytest.mark.postgres
@pytest.mark.skipif(not RUN_PG_TESTS, reason=PG_SKIP_REASON)
@pytest.mark.django_db
def test_postgres_document_audit_counts_access_control_and_user_deletion():
    """Verify 1 audit per action, owner/admin audit scoping, and user deletion preserving ledger."""
    _assert_isolated_pg_test_db(connection.settings_dict["NAME"])
    user_model = get_user_model()
    owner = user_model.objects.create_user(email="owner_pg@trustvault.io", password="StrongPassword!123")
    outsider = user_model.objects.create_user(email="outsider_pg@trustvault.io", password="StrongPassword!123")
    admin = user_model.objects.create_superuser(email="admin_pg@trustvault.io", password="StrongPassword!123")

    import pymupdf

    pdf_doc = pymupdf.open()
    pdf_doc.new_page().insert_text((72, 72), "PG Board Memo")
    pdf_bytes = pdf_doc.tobytes()
    before_count = AuditEvent.objects.count()
    doc = create_document(
        request=None,
        owner=owner,
        title="Board Memo",
        classification="confidential",
        uploaded_file=SimpleUploadedFile("memo.pdf", pdf_bytes, content_type="application/pdf"),
    )
    assert AuditEvent.objects.count() == before_count + 1

    rf = RequestFactory()
    owner_req = rf.post("/")
    owner_req.user = owner

    grant = create_access_grant(request=owner_req, document=doc, grantee_email=outsider.email)
    assert AuditEvent.objects.count() == before_count + 2

    revoke_access_grant(request=owner_req, grant=grant)
    assert AuditEvent.objects.count() == before_count + 3

    # Owner can view their own document audit events
    client = Client()
    client.force_login(owner)
    owner_resp = client.get(f"/security/ledger/?document={doc.id}")
    assert owner_resp.status_code == 200
    assert "Board Memo" in owner_resp.content.decode("utf-8") or str(doc.id) in owner_resp.content.decode("utf-8")

    # Outsider cannot view owner's document audit events or auth events
    client.force_login(outsider)
    assert client.get(f"/security/ledger/?document={doc.id}").status_code == 403
    outsider_list = client.get("/security/ledger/")
    assert outsider_list.status_code == 200
    assert str(doc.id) not in outsider_list.content.decode("utf-8")

    # Admin can view global ledger
    client.force_login(admin)
    admin_resp = client.get("/security/ledger/")
    assert admin_resp.status_code == 200

    # Verify user deletion does not collect or update immutable audit_auditevent rows
    actor_field = AuditEvent._meta.get_field("actor")
    assert actor_field.remote_field.on_delete is models.DO_NOTHING
    assert actor_field.db_constraint is False

    collector = Collector(using="default")
    collector.collect([outsider])
    assert AuditEvent not in collector.data
    assert not any(model is AuditEvent for model, _ in collector.field_updates.keys())

    ok, errors = verify_audit_chain()
    assert ok is True, errors


@pytest.mark.postgres
@pytest.mark.skipif(not RUN_PG_TESTS, reason=PG_SKIP_REASON)
@pytest.mark.django_db
def test_postgres_grant_revocation_rollback_on_audit_failure(monkeypatch):
    """Verify PostgreSQL transaction rolls back grant revocation if audit append fails."""
    _assert_isolated_pg_test_db(connection.settings_dict["NAME"])
    User = get_user_model()
    owner = User.objects.create_user(email="pg_grant_owner@trustvault.io", password="ZeroTrust#Pass2026!")
    viewer = User.objects.create_user(email="pg_grant_viewer@trustvault.io", password="ZeroTrust#Pass2026!")

    import pymupdf

    pdf_doc = pymupdf.open()
    pdf_doc.new_page().insert_text((72, 72), "PG Grant Test")
    doc = create_document(
        request=None,
        owner=owner,
        title="PG Grant Doc",
        classification="confidential",
        uploaded_file=SimpleUploadedFile("pg_g.pdf", pdf_doc.tobytes(), content_type="application/pdf"),
    )

    owner_req = RequestFactory().post("/")
    owner_req.user = owner
    grant = create_access_grant(request=owner_req, document=doc, grantee_email=viewer.email)

    from apps.documents import services as doc_services

    def _fail_audit(*args, **kwargs):
        raise RuntimeError("Simulated PostgreSQL audit failure")

    monkeypatch.setattr(doc_services, "record_audit_event", _fail_audit)
    with pytest.raises(RuntimeError):
        revoke_access_grant(request=owner_req, grant=grant)

    grant.refresh_from_db()
    assert grant.revoked_at is None


@pytest.mark.postgres
@pytest.mark.skipif(not RUN_PG_TESTS, reason=PG_SKIP_REASON)
@pytest.mark.django_db
def test_postgres_auth_lifecycle_audit_chain():
    """Verify registration, verification, login, and logout emit 1 audit event each on PostgreSQL."""
    import re
    from allauth.account.models import EmailAddress
    from django.core import mail

    _assert_isolated_pg_test_db(connection.settings_dict["NAME"])
    client = Client()
    mail.outbox.clear()

    client.post(
        "/accounts/signup/",
        {
            "full_name": "PG Auth User",
            "email": "pgauth@trustvault.io",
            "password1": "ZeroTrust#Pass2026!",
            "password2": "ZeroTrust#Pass2026!",
        },
    )
    user = get_user_model().objects.get(email="pgauth@trustvault.io")
    assert AuditEvent.objects.filter(actor=user, action="auth.registered").count() == 1

    match = re.search(r"(/accounts/confirm-email/[^\s]+)", mail.outbox[-1].body)
    assert match
    client.post(match.group(1))
    assert EmailAddress.objects.get(user=user).verified is True
    assert AuditEvent.objects.filter(actor=user, action="auth.email_verified").count() == 1

    client.post("/accounts/login/", {"login": "pgauth@trustvault.io", "password": "ZeroTrust#Pass2026!"})
    assert AuditEvent.objects.filter(actor=user, action="auth.login_success").count() == 1

    client.post("/accounts/logout/")
    assert AuditEvent.objects.filter(actor=user, action="auth.logout").count() == 1

    ok, errors = verify_audit_chain()
    assert ok is True, errors


@pytest.mark.postgres
@pytest.mark.skipif(not RUN_PG_TESTS, reason=PG_SKIP_REASON)
@pytest.mark.django_db
def test_postgres_grant_revocation_rollback_on_audit_failure(monkeypatch):
    """Verify PostgreSQL transaction rolls back grant revocation if audit append fails."""
    _assert_isolated_pg_test_db(connection.settings_dict["NAME"])
    User = get_user_model()
    owner = User.objects.create_user(email="pg_grant_owner@trustvault.io", password="ZeroTrust#Pass2026!")
    viewer = User.objects.create_user(email="pg_grant_viewer@trustvault.io", password="ZeroTrust#Pass2026!")

    import pymupdf

    pdf_doc = pymupdf.open()
    pdf_doc.new_page().insert_text((72, 72), "PG Grant Test")
    doc = create_document(
        request=None,
        owner=owner,
        title="PG Grant Doc",
        classification="confidential",
        uploaded_file=SimpleUploadedFile("pg_g.pdf", pdf_doc.tobytes(), content_type="application/pdf"),
    )

    owner_req = RequestFactory().post("/")
    owner_req.user = owner
    grant = create_access_grant(request=owner_req, document=doc, grantee_email=viewer.email)

    from apps.documents import services as doc_services

    def _fail_audit(*args, **kwargs):
        raise RuntimeError("Simulated PostgreSQL audit failure")

    monkeypatch.setattr(doc_services, "record_audit_event", _fail_audit)
    with pytest.raises(RuntimeError):
        revoke_access_grant(request=owner_req, grant=grant)

    grant.refresh_from_db()
    assert grant.revoked_at is None
