"""Targeted tests for HTTPS transactional email backend and production fail-closed settings."""

import os
import subprocess
import sys

import pytest
import requests
from django.core.exceptions import ImproperlyConfigured
from django.core.mail import EmailMultiAlternatives

from apps.core.email_backends import HttpsTransactionalEmailBackend


def _valid_prod_env() -> dict[str, str]:
    env = os.environ.copy()
    env.update(
        {
            "DJANGO_SETTINGS_MODULE": "config.settings.prod",
            "DJANGO_SECRET_KEY": "test-only-placeholder-secret-key-at-least-50-characters-long",
            "DJANGO_ALLOWED_HOSTS": "trustvault.onrender.com",
            "DJANGO_CSRF_TRUSTED_ORIGINS": "https://trustvault.onrender.com",
            "TRUSTVAULT_DB_ROLE": "runtime",
            "DB_USER": "trustvault_app",
            "DB_PASSWORD": "test-only-db-password",
            "DB_SSLMODE": "require",
            "REDIS_URL": "rediss://default:test@example.upstash.io:6379",
            "USE_S3_PRIVATE_STORAGE": "True",
            "AWS_STORAGE_BUCKET_NAME": "trustvault-private",
            "AWS_S3_ENDPOINT_URL": "https://example.supabase.co/storage/v1/s3",
            "AWS_S3_REGION_NAME": "ap-south-1",
            "AWS_ACCESS_KEY_ID": "test-access-key",
            "AWS_SECRET_ACCESS_KEY": "test-secret-key",
            "ACCOUNT_EMAIL_VERIFICATION": "mandatory",
            "EMAIL_API_PROVIDER": "brevo",
            "EMAIL_API_KEY": "test-api-key",
            "DEFAULT_FROM_EMAIL": "TrustVault <noreply@example.com>",
        }
    )
    return env


def test_https_email_backend_brevo_and_resend(settings, monkeypatch):
    captured = {}

    class _FakeResp:
        def raise_for_status(self):
            return None

    def _fake_post(url, json=None, headers=None, timeout=None):
        captured["url"] = url
        captured["json"] = json
        captured["headers"] = headers
        captured["timeout"] = timeout
        return _FakeResp()

    monkeypatch.setattr(requests, "post", _fake_post)

    settings.EMAIL_API_PROVIDER = "brevo"
    settings.EMAIL_API_KEY = "brevo-test-key"
    settings.DEFAULT_FROM_EMAIL = "TrustVault <sender@example.com>"
    msg = EmailMultiAlternatives(
        subject="Verify your email",
        body="Click the link",
        to=["user@example.com"],
    )
    msg.attach_alternative("<p>Click the link</p>", "text/html")

    backend = HttpsTransactionalEmailBackend()
    assert backend.send_messages([msg]) == 1
    assert captured["url"] == "https://api.brevo.com/v3/smtp/email"
    assert captured["headers"]["api-key"] == "brevo-test-key"
    assert captured["json"]["sender"] == {"email": "sender@example.com", "name": "TrustVault"}
    assert captured["json"]["htmlContent"] == "<p>Click the link</p>"

    settings.EMAIL_API_PROVIDER = "resend"
    settings.EMAIL_API_KEY = "resend-test-key"
    backend_resend = HttpsTransactionalEmailBackend()
    assert backend_resend.send_messages([msg]) == 1
    assert captured["url"] == "https://api.resend.com/emails"
    assert captured["headers"]["Authorization"] == "Bearer resend-test-key"
    assert captured["json"]["html"] == "<p>Click the link</p>"


def test_https_email_backend_fails_closed_without_api_key_or_bad_http(settings, monkeypatch):
    settings.EMAIL_API_PROVIDER = "brevo"
    settings.EMAIL_API_KEY = ""
    settings.DEFAULT_FROM_EMAIL = "TrustVault <sender@example.com>"
    msg = EmailMultiAlternatives(subject="Hi", body="Body", to=["u@example.com"])

    backend = HttpsTransactionalEmailBackend()
    with pytest.raises(ImproperlyConfigured):
        backend.send_messages([msg])

    settings.EMAIL_API_KEY = "brevo-test-key"

    class _ErrorResp:
        def raise_for_status(self):
            raise requests.HTTPError("401 Unauthorized")

    monkeypatch.setattr(requests, "post", lambda *a, **kw: _ErrorResp())
    backend_err = HttpsTransactionalEmailBackend()
    with pytest.raises(requests.HTTPError):
        backend_err.send_messages([msg])


@pytest.mark.parametrize(
    "override",
    [
        {"DB_SSLMODE": "prefer"},
        {"DB_SSLMODE": "disable"},
        {"TRUSTVAULT_DB_ROLE": "migrator"},
        {"DB_USER": "postgres"},
        {"AWS_S3_REGION_NAME": ""},
        {"REDIS_URL": ""},
        {"EMAIL_API_KEY": ""},
    ],
)
def test_prod_settings_fail_closed_on_insecure_or_missing_env(override):
    env = _valid_prod_env()
    env.update(override)
    proc = subprocess.run(
        [sys.executable, "-c", "import config.settings.prod"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
    assert "ImproperlyConfigured" in proc.stderr


def test_prod_settings_accept_valid_hardened_env():
    env = _valid_prod_env()
    proc = subprocess.run(
        [sys.executable, "-c", "import config.settings.prod as p; assert p.DATABASES['default']['OPTIONS']['sslmode'] == 'require'; assert p.EMAIL_BACKEND == 'apps.core.email_backends.HttpsTransactionalEmailBackend'"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
