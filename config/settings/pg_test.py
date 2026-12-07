"""Isolated PostgreSQL integration test settings for TrustVault.

Explicitly targets `PG_TEST_DB_NAME` (default: `trustvault_test_db`) and refuses
to load if configured to target `trustvault_db`. Designed to run with
`--reuse-db` so `pytest-django` never attempts `CREATE DATABASE` (preserving
`NOCREATEDB` on both `trustvault_migrator` and `trustvault_app`).
"""
import os

from django.core.exceptions import ImproperlyConfigured

from .base import *  # noqa: F401, F403
from .base import env_list

ALLOWED_PG_TEST_DB = "trustvault_test_db"
_PG_TEST_DB = os.environ.get("PG_TEST_DB_NAME", ALLOWED_PG_TEST_DB).strip()
if _PG_TEST_DB != ALLOWED_PG_TEST_DB:
    raise ImproperlyConfigured(
        f"PostgreSQL integration tests may ONLY target '{ALLOWED_PG_TEST_DB}', "
        f"got '{_PG_TEST_DB}'."
    )

SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY") or "test-only-ephemeral-pg-key-not-for-production"
DEBUG = False
ALLOWED_HOSTS = env_list("DJANGO_ALLOWED_HOSTS", default=["testserver", "localhost", "127.0.0.1"])

DATABASES = {
    "default": {
        **DATABASES["default"],  # noqa: F405
        "NAME": _PG_TEST_DB,
        "TEST": {
            "NAME": _PG_TEST_DB,
        },
    }
}

STORAGES = {
    **STORAGES,  # noqa: F405
    "staticfiles": {
        "BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage",
    },
}

EMAIL_BACKEND = "django.core.mail.backends.locmem.EmailBackend"
