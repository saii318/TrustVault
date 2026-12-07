"""Isolated test settings for Phase 1 foundation tests.

NOTE: SQLite in-memory is used here strictly for isolated Phase 1 unit tests
(custom user model, password hashing, email normalization, Allauth wiring,
template rendering). It does NOT validate PostgreSQL-specific security
guarantees (role separation, append-only audit triggers, or locking).
All future security integration tests must run against PostgreSQL.
"""
from .base import *  # noqa: F401, F403

SECRET_KEY = "test-only-ephemeral-secret-key-not-for-production"
DEBUG = False
ALLOWED_HOSTS = ["testserver", "localhost", "127.0.0.1"]

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": ":memory:",
    }
}

# Use WhiteNoise's non-manifest storage in tests when collectstatic hasn't run.
STORAGES = {
    **STORAGES,  # noqa: F405
    "staticfiles": {
        "BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage",
    },
}

EMAIL_BACKEND = "django.core.mail.backends.locmem.EmailBackend"
