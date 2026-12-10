"""HTTPS transactional email backend for Django and django-allauth (Brevo & Resend)."""

from __future__ import annotations

import os
from email.utils import parseaddr

import requests
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.core.mail.backends.base import BaseEmailBackend


class HttpsTransactionalEmailBackend(BaseEmailBackend):
    """Send emails over HTTPS REST API (no outbound SMTP ports required).

    Supports:
    - ``brevo`` (default): Free 300/day with a verified single sender email (no custom domain required).
    - ``resend``: Free tier with a verified custom domain.
    """

    PROVIDERS = {
        "brevo": "https://api.brevo.com/v3/smtp/email",
        "resend": "https://api.resend.com/emails",
    }

    def __init__(self, fail_silently: bool = False, **kwargs):
        super().__init__(fail_silently=fail_silently, **kwargs)
        self.provider = (
            getattr(settings, "EMAIL_API_PROVIDER", os.environ.get("EMAIL_API_PROVIDER", "brevo"))
            .strip()
            .lower()
        )
        self.api_key = getattr(settings, "EMAIL_API_KEY", os.environ.get("EMAIL_API_KEY", "")).strip()
        self.timeout = int(getattr(settings, "EMAIL_API_TIMEOUT", 10))
        if self.provider not in self.PROVIDERS:
            raise ImproperlyConfigured(
                f"Unsupported EMAIL_API_PROVIDER '{self.provider}'. Must be one of {sorted(self.PROVIDERS)}."
            )

    def _build_payload(self, message) -> tuple[str, dict[str, str], dict]:
        endpoint = self.PROVIDERS[self.provider]
        if not endpoint.startswith("https://"):
            raise ImproperlyConfigured("Transactional email endpoint must use HTTPS.")
        if not self.api_key:
            raise ImproperlyConfigured("EMAIL_API_KEY must be configured for HTTPS email delivery.")

        from_header = (message.from_email or getattr(settings, "DEFAULT_FROM_EMAIL", "")).strip()
        from_name, from_email = parseaddr(from_header)
        if not from_email:
            raise ImproperlyConfigured("A valid sender email (DEFAULT_FROM_EMAIL) is required.")

        html_body = None
        for alt_content, mimetype in getattr(message, "alternatives", []):
            if mimetype == "text/html":
                html_body = alt_content
                break

        if self.provider == "brevo":
            headers = {
                "api-key": self.api_key,
                "Content-Type": "application/json",
                "Accept": "application/json",
            }
            payload: dict = {
                "sender": {"email": from_email, **({"name": from_name} if from_name else {})},
                "to": [{"email": addr} for addr in message.to],
                "subject": message.subject,
                "textContent": message.body or "",
            }
            if html_body:
                payload["htmlContent"] = html_body
            if message.cc:
                payload["cc"] = [{"email": addr} for addr in message.cc]
            if message.bcc:
                payload["bcc"] = [{"email": addr} for addr in message.bcc]
            if message.reply_to:
                payload["replyTo"] = {"email": message.reply_to[0]}
            return endpoint, headers, payload

        # Resend HTTPS API
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        formatted_from = f"{from_name} <{from_email}>" if from_name else from_email
        payload = {
            "from": formatted_from,
            "to": list(message.to),
            "subject": message.subject,
            "text": message.body or "",
        }
        if html_body:
            payload["html"] = html_body
        if message.cc:
            payload["cc"] = list(message.cc)
        if message.bcc:
            payload["bcc"] = list(message.bcc)
        if message.reply_to:
            payload["reply_to"] = list(message.reply_to)
        return endpoint, headers, payload

    def send_messages(self, email_messages) -> int:
        if not email_messages:
            return 0
        sent = 0
        for message in email_messages:
            if not message.to:
                continue
            try:
                endpoint, headers, payload = self._build_payload(message)
                resp = requests.post(endpoint, json=payload, headers=headers, timeout=self.timeout)
                resp.raise_for_status()
                sent += 1
            except Exception:
                if not self.fail_silently:
                    raise
        return sent
