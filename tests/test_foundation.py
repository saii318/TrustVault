"""Phase 1 foundation tests for TrustVault.

NOTE: These isolated tests run against `config.settings.test` (SQLite in-memory)
and do NOT validate PostgreSQL-specific security guarantees (role privilege
separation, append-only audit triggers, or locking). All future security
integration tests must run against PostgreSQL.
"""
import os
import uuid
from unittest.mock import patch

import pytest
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.exceptions import ImproperlyConfigured
from django.db import IntegrityError
from django.test import Client, RequestFactory
from django.urls import reverse

from apps.audit.services import _client_ip
from config.settings.base import require_env


@pytest.mark.django_db
def test_custom_user_model_configuration():
    """Verify AUTH_USER_MODEL uses accounts.User with UUID PK and email identity."""
    user_model = get_user_model()
    assert settings.AUTH_USER_MODEL == "accounts.User"
    assert user_model.USERNAME_FIELD == "email"
    assert user_model.REQUIRED_FIELDS == []

    user = user_model.objects.create_user(email="Alice@Example.COM", password="StrongPassword!123")
    assert isinstance(user.id, uuid.UUID)
    assert user.email == "alice@example.com"
    assert user.is_staff is False
    assert user.is_superuser is False


@pytest.mark.django_db
def test_password_hashing_uses_argon2():
    """Verify passwords are hashed with Argon2 and never stored in plaintext."""
    user_model = get_user_model()
    raw_password = "ZeroTrust#Password99"
    user = user_model.objects.create_user(email="security@trustvault.local", password=raw_password)

    assert user.password != raw_password
    assert user.password.startswith("argon2")
    assert user.check_password(raw_password) is True
    assert user.check_password("wrong-password") is False


@pytest.mark.django_db
def test_email_uniqueness_and_normalization():
    """Verify normalized email addresses enforce uniqueness across case variants."""
    user_model = get_user_model()
    user_model.objects.create_user(email="Auditor@TrustVault.io", password="StrongPassword!123")

    with pytest.raises(IntegrityError):
        user_model.objects.create_user(email="auditor@trustvault.io", password="AnotherPassword!123")


@pytest.mark.django_db
def test_case_insensitive_email_uniqueness_bypasses_save():
    """Verify DB-level Lower(email) unique constraint blocks bulk_create duplicates."""
    user_model = get_user_model()
    user_model.objects.create_user(email="bulk@trustvault.io", password="StrongPassword!123")

    duplicate = user_model(email="BULK@TrustVault.io")
    duplicate.set_unusable_password()
    with pytest.raises(IntegrityError):
        user_model.objects.bulk_create([duplicate])


def test_authentication_and_allauth_security_settings():
    """Verify Allauth, session, and anti-linking security settings."""
    assert settings.SESSION_ENGINE == "django.contrib.sessions.backends.db"
    assert settings.SESSION_COOKIE_HTTPONLY is True
    assert settings.CSRF_COOKIE_HTTPONLY is True
    assert settings.X_FRAME_OPTIONS == "DENY"

    assert settings.ACCOUNT_UNIQUE_EMAIL is True
    assert settings.ACCOUNT_PREVENT_ENUMERATION is True
    assert settings.SOCIALACCOUNT_EMAIL_AUTHENTICATION is False
    assert settings.SOCIALACCOUNT_EMAIL_AUTHENTICATION_AUTO_CONNECT is False
    assert "allauth.account.auth_backends.AuthenticationBackend" in settings.AUTHENTICATION_BACKENDS
    assert "allauth.socialaccount.providers.google" in settings.INSTALLED_APPS


def test_environment_variable_requirement():
    """Verify require_env fails closed when required secrets are missing."""
    with patch.dict(os.environ, {}, clear=True):
        with pytest.raises(ImproperlyConfigured):
            require_env("DJANGO_SECRET_KEY")


@pytest.mark.django_db
def test_base_template_and_health_endpoints():
    """Verify base template renders TrustVault branding, local assets, and security headers."""
    client = Client()

    home_resp = client.get(reverse("core:home"))
    assert home_resp.status_code == 200
    body = home_resp.content.decode("utf-8")
    assert "TrustVault" in body
    assert "Every Access Verified." in body
    assert "/static/img/favicon.svg" in body
    assert "/static/css/app.css" in body
    assert "/static/vendor/htmx.min.js" in body
    assert "/static/js/app.js" in body
    assert "/static/vendor/alpine.min.js" in body
    assert "X-Content-Type-Options" in home_resp.headers
    assert "Content-Security-Policy" in home_resp.headers
    assert "unsafe-eval" not in home_resp.headers["Content-Security-Policy"]

    health_resp = client.get(reverse("core:health"))
    assert health_resp.status_code == 200
    assert health_resp.json() == {"status": "ok", "service": "trustvault"}


def test_client_ip_ignores_untrusted_x_forwarded_for():
    """Verify _client_ip does not trust arbitrary X-Forwarded-For headers by default."""
    rf = RequestFactory()
    req = rf.get("/", HTTP_X_FORWARDED_FOR="203.0.113.99", REMOTE_ADDR="127.0.0.1")
    assert _client_ip(req) == "127.0.0.1"
