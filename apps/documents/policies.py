"""Server-side document authorization policies (fail-closed)."""
from __future__ import annotations

from dataclasses import dataclass

from django.db.models import Q
from django.utils import timezone

from apps.documents.models import AccessGrant, Document


@dataclass(frozen=True, slots=True)
class AuthorizationDecision:
    allowed: bool
    reason: str
    policy_code: str = "DEFAULT_DENY"


def deny(reason: str, code: str = "DEFAULT_DENY") -> AuthorizationDecision:
    return AuthorizationDecision(False, reason, code)


def allow(reason: str = "Allowed.", code: str = "ALLOW") -> AuthorizationDecision:
    return AuthorizationDecision(True, reason, code)


def is_owner(actor, document: Document) -> bool:
    return bool(actor and actor.is_authenticated and document.owner_id == actor.id)


def _check_actor_eligible(actor) -> AuthorizationDecision | None:
    if not actor or not getattr(actor, "is_authenticated", False):
        return deny("Authentication required.", "AUTH_REQUIRED")
    if not getattr(actor, "is_active", True) or getattr(actor, "is_locked_down", False):
        return deny("Account is inactive or locked down.", "ACCOUNT_INACTIVE")
    if hasattr(actor, "emailaddress_set") and actor.emailaddress_set.exists():
        if not actor.emailaddress_set.filter(verified=True).exists():
            return deny("Email verification is required.", "EMAIL_UNVERIFIED")
    return None


def can_manage_document(actor, document: Document) -> AuthorizationDecision:
    blocked = _check_actor_eligible(actor)
    if blocked is not None:
        return blocked
    if is_owner(actor, document):
        return allow("Owner access.", "OWNER")
    if getattr(actor, "is_staff", False) or getattr(actor, "is_superuser", False):
        return allow("Administrative access.", "ADMIN")
    return deny("Only the document owner or an authorized administrator may perform this action.", "OWNER_OR_ADMIN_REQUIRED")


def can_view_document(actor, document: Document) -> AuthorizationDecision:
    blocked = _check_actor_eligible(actor)
    if blocked is not None:
        return blocked
    if not document.is_active:
        return deny("Document is unavailable.", "DOCUMENT_INACTIVE")
    if is_owner(actor, document):
        return allow("Owner access.", "OWNER")
    if getattr(actor, "is_staff", False) or getattr(actor, "is_superuser", False):
        return allow("Administrative access.", "ADMIN")

    now = timezone.now()
    grant = (
        AccessGrant.objects.filter(
            document=document,
            grantee_email__iexact=getattr(actor, "email", ""),
            revoked_at__isnull=True,
        )
        .filter(Q(expires_at__isnull=True) | Q(expires_at__gt=now))
        .order_by("-created_at")
        .first()
    )
    if grant:
        return allow("Active access grant.", "ACTIVE_GRANT")
    return deny("No active access grant for this document.", "NO_ACTIVE_GRANT")
