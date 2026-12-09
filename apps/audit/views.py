"""Views for audit ledger / security monitor."""
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.shortcuts import render
from django.views.decorators.http import require_GET

from apps.audit.models import AuditEvent
from apps.audit.services import verify_audit_chain_detailed
from apps.documents.models import Document


def _is_admin(user) -> bool:
    return bool(user.is_authenticated and (user.is_staff or user.is_superuser))


@login_required
@require_GET
def audit_log_view(request):
    """Show global ledger + full verification to admins, or document-scoped audit events to owners."""
    is_admin = _is_admin(request.user)
    document_id = (request.GET.get("document") or "").strip()

    if is_admin:
        qs = AuditEvent.objects.select_related("actor")
        if document_id:
            qs = qs.filter(target_type="document", target_id=document_id)
        events = qs.order_by("-chain_index", "-created_at", "-id")[:200]
        verification = verify_audit_chain_detailed(limit=None)
        scope_label = "Global Trust Ledger (Full Chain Verified)"
    else:
        owned_ids = {str(doc_id) for doc_id in Document.objects.filter(owner=request.user).values_list("id", flat=True)}
        if document_id:
            if document_id not in owned_ids:
                raise PermissionDenied("You are not authorized to view audit events for this document.")
            scoped_ids = {document_id}
        else:
            scoped_ids = owned_ids
        events = (
            AuditEvent.objects.filter(target_type="document", target_id__in=scoped_ids)
            .select_related("actor")
            .order_by("-chain_index", "-created_at", "-id")[:200]
        )
        verification = None
        scope_label = "Owner-Scoped Document Audit Events"

    return render(
        request,
        "audit/log.html",
        {
            "events": events,
            "is_admin": is_admin,
            "scope_label": scope_label,
            "verification": verification,
            "chain_valid": verification.is_valid if verification else None,
            "chain_errors": verification.errors[:10] if verification else [],
        },
    )
