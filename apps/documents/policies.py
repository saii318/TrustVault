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


def _active_grant_for(actor, document: Document) -> AccessGrant | None:
    now = timezone.now()
    return (
        AccessGrant.objects.filter(
            document=document,
            grantee_email__iexact=getattr(actor, "email", ""),
            revoked_at__isnull=True,
        )
        .filter(Q(expires_at__isnull=True) | Q(expires_at__gt=now))
        .order_by("-created_at")
        .first()
    )


def can_manage_document(actor, document: Document) -> AuthorizationDecision:
    blocked = _check_actor_eligible(actor)
    if blocked is not None:
        return blocked
    if document.is_deleted:
        return deny("Document is unavailable.", "DOCUMENT_DELETED")
    if is_owner(actor, document):
        return allow("Owner access.", "OWNER")
    if getattr(actor, "is_staff", False) or getattr(actor, "is_superuser", False):
        return allow("Administrative access.", "ADMIN")
    return deny("Only the document owner or an authorized administrator may perform this action.", "OWNER_OR_ADMIN_REQUIRED")


def can_view_document(actor, document: Document) -> AuthorizationDecision:
    blocked = _check_actor_eligible(actor)
    if blocked is not None:
        return blocked
    if document.is_deleted:
        return deny("Document is unavailable.", "DOCUMENT_INACTIVE")
    if is_owner(actor, document):
        return allow("Owner access.", "OWNER")
    if getattr(actor, "is_staff", False) or getattr(actor, "is_superuser", False):
        return allow("Administrative access.", "ADMIN")

    grant = _active_grant_for(actor, document)
    if grant is None:
        return deny("No active access grant for this document.", "GRANT_REQUIRED")
    return allow("Active grant access.", "ACTIVE_GRANT")


def can_download_document(actor, document: Document) -> AuthorizationDecision:
    blocked = _check_actor_eligible(actor)
    if blocked is not None:
        return blocked
    if document.is_deleted:
        return deny("Document is unavailable.", "DOCUMENT_INACTIVE")
    if is_owner(actor, document):
        return allow("Owner download access.", "OWNER")
    if getattr(actor, "is_staff", False) or getattr(actor, "is_superuser", False):
        return allow("Administrative download access.", "ADMIN")

    grant = _active_grant_for(actor, document)
    if grant is None:
        return deny("No active download grant for this document.", "GRANT_REQUIRED")
    if grant.permission != AccessGrant.Permission.DOWNLOAD:
        return deny("View-only recipients cannot download original files.", "VIEW_ONLY_NO_DOWNLOAD")
    return allow("Active download grant.", "ACTIVE_DOWNLOAD_GRANT")


def can_delete_document(actor, document: Document) -> AuthorizationDecision:
    return can_manage_document(actor, document)


def can_verify_integrity(actor, document: Document) -> AuthorizationDecision:
    return can_manage_document(actor, document)
