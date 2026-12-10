"""Production settings for TrustVault."""
import os

from django.core.exceptions import ImproperlyConfigured

from .base import *  # noqa: F401, F403
from .base import ACCOUNT_EMAIL_VERIFICATION, DATABASES, env_bool, env_list, require_env

SECRET_KEY = require_env("DJANGO_SECRET_KEY")
DEBUG = False

ALLOWED_HOSTS = env_list("DJANGO_ALLOWED_HOSTS")
if not ALLOWED_HOSTS:
    raise ImproperlyConfigured("DJANGO_ALLOWED_HOSTS must be set in production.")

CSRF_TRUSTED_ORIGINS = env_list("DJANGO_CSRF_TRUSTED_ORIGINS")
if not CSRF_TRUSTED_ORIGINS:
    raise ImproperlyConfigured("DJANGO_CSRF_TRUSTED_ORIGINS must be set in production.")

# Enforce least-privilege runtime database role and TLS in production.
_DB_ROLE = os.environ.get("TRUSTVAULT_DB_ROLE", "").strip().lower()
if _DB_ROLE != "runtime":
    raise ImproperlyConfigured("TRUSTVAULT_DB_ROLE must be explicitly set to 'runtime' in production.")

_DB_USER = os.environ.get("DB_USER", "").strip()
if _DB_USER != "trustvault_app":
    raise ImproperlyConfigured("DB_USER must be 'trustvault_app' in production.")

require_env("DB_PASSWORD")
_DB_SSLMODE = os.environ.get("DB_SSLMODE", "require").strip().lower()
if _DB_SSLMODE not in {"require", "verify-ca", "verify-full"}:
    raise ImproperlyConfigured(
        "DB_SSLMODE must be one of {'require', 'verify-ca', 'verify-full'} in production."
    )
DATABASES["default"]["OPTIONS"]["sslmode"] = _DB_SSLMODE

# Shared Redis cache & rate-limiting backend (no silent fallback to LocMemCache).
_REDIS_URL = require_env("REDIS_URL")
CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.redis.RedisCache",
        "LOCATION": _REDIS_URL,
    }
}

# Enforce private S3-compatible object storage in production (never Render ephemeral disk).
USE_S3_PRIVATE_STORAGE = env_bool("USE_S3_PRIVATE_STORAGE", default=True)
if not USE_S3_PRIVATE_STORAGE:
    raise ImproperlyConfigured("USE_S3_PRIVATE_STORAGE must be True in production.")
require_env("AWS_STORAGE_BUCKET_NAME")
require_env("AWS_S3_ENDPOINT_URL")
require_env("AWS_S3_REGION_NAME")
require_env("AWS_ACCESS_KEY_ID")
require_env("AWS_SECRET_ACCESS_KEY")

# Production HTTPS transactional email API (Brevo or Resend; no outbound SMTP ports required).
EMAIL_BACKEND = "apps.core.email_backends.HttpsTransactionalEmailBackend"
EMAIL_API_PROVIDER = os.environ.get("EMAIL_API_PROVIDER", "brevo").strip().lower()
if EMAIL_API_PROVIDER not in {"brevo", "resend"}:
    raise ImproperlyConfigured("EMAIL_API_PROVIDER must be 'brevo' or 'resend' in production.")
EMAIL_API_KEY = os.environ.get("EMAIL_API_KEY", "").strip()
DEFAULT_FROM_EMAIL = os.environ.get("DEFAULT_FROM_EMAIL", "").strip()
if ACCOUNT_EMAIL_VERIFICATION == "mandatory":
    if not EMAIL_API_KEY:
        raise ImproperlyConfigured(
            "EMAIL_API_KEY must be configured when ACCOUNT_EMAIL_VERIFICATION=mandatory in production."
        )
    if not DEFAULT_FROM_EMAIL:
        raise ImproperlyConfigured(
            "DEFAULT_FROM_EMAIL must be configured when ACCOUNT_EMAIL_VERIFICATION=mandatory in production."
        )

SECURE_SSL_REDIRECT = env_bool("SECURE_SSL_REDIRECT", default=True)
SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
SECURE_HSTS_SECONDS = int(os.environ.get("SECURE_HSTS_SECONDS", "31536000"))
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_HSTS_PRELOAD = True
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
