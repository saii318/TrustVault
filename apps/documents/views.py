"""Views for confidential document vault."""
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import models
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from apps.audit.services import record_audit_event
from apps.documents.forms import AccessGrantForm, DocumentUploadForm
from apps.documents.models import AccessGrant, Document
from apps.documents.policies import can_manage_document
from apps.documents.services import (
    create_access_grant,
    create_document,
    get_document_for_manage_or_404,
    get_document_for_view_or_404,
    render_watermarked_page_png,
    revoke_access_grant,
)


@login_required
@require_http_methods(["GET", "POST"])
def vault_view(request):
    form = DocumentUploadForm()
    if request.method == "POST":
        form = DocumentUploadForm(request.POST, request.FILES)
        if form.is_valid():
            try:
                doc = create_document(
                    request=request,
                    owner=request.user,
                    title=form.cleaned_data["title"],
                    classification=form.cleaned_data["classification"],
                    uploaded_file=form.cleaned_data["file"],
                )
                messages.success(request, "Document uploaded securely.")
                return redirect("documents:detail", pk=doc.pk)
            except (ValidationError, PermissionDenied) as e:
                messages.error(request, str(e))
    owned = Document.objects.filter(owner=request.user).order_by("-created_at")
    shared = (
        Document.objects.filter(
            access_grants__grantee_email__iexact=request.user.email,
            access_grants__revoked_at__isnull=True,
        )
        .filter(models.Q(access_grants__expires_at__isnull=True) | models.Q(access_grants__expires_at__gt=timezone.now()))
        .exclude(owner=request.user)
        .distinct()
        .order_by("-created_at")
    )
    return render(request, "documents/vault.html", {"form": form, "owned_documents": owned, "shared_documents": shared})


@login_required
@require_GET
def document_detail_view(request, pk):
    doc = get_document_for_view_or_404(request=request, pk=pk)
    decision = can_manage_document(request.user, doc)
    can_manage = decision.allowed
    grants = doc.access_grants.select_related("granted_by", "revoked_by").order_by("-created_at") if can_manage else []
    grant_form = AccessGrantForm() if can_manage else None
    record_audit_event(
        actor=request.user,
        action="document.metadata_viewed",
        target_type="document",
        target_id=str(doc.id),
        outcome="success",
        request=request,
        metadata={"title": doc.title},
    )
    return render(
        request,
        "documents/detail.html",
        {
            "document": doc,
            "grants": grants,
            "grant_form": grant_form,
            "can_manage": can_manage,
            "page_range": range(1, (doc.page_count or 0) + 1),
        },
    )


@login_required
@require_GET
def document_preview_page_view(request, pk, page: int):
    doc = get_document_for_view_or_404(request=request, pk=pk)
    try:
        png = render_watermarked_page_png(
            document=doc,
            page_number=page,
            viewer_label=request.user.email,
        )
    except ValidationError as e:
        return HttpResponse(str(e), status=400)
    record_audit_event(
        actor=request.user,
        action="document.page_rendered",
        target_type="document",
        target_id=str(doc.id),
        outcome="success",
        request=request,
        metadata={"page": page},
    )
    resp = HttpResponse(png, content_type="image/png")
    resp["Cache-Control"] = "private, no-store, max-age=0"
    resp["X-Content-Type-Options"] = "nosniff"
    resp["Content-Disposition"] = f'inline; filename="{doc.id}-p{page}.png"'
    return resp


@login_required
@require_POST
def create_grant_view(request, pk):
    doc = get_document_for_manage_or_404(request=request, pk=pk)
    form = AccessGrantForm(request.POST)
    if not form.is_valid():
        messages.error(request, "Please provide a valid recipient email/expiry.")
        return redirect("documents:detail", pk=doc.pk)
    try:
        create_access_grant(
            request=request,
            document=doc,
            grantee_email=form.cleaned_data["grantee_email"],
            expires_at=form.cleaned_data.get("expires_at"),
        )
        messages.success(request, "Access grant saved.")
    except (ValidationError, PermissionDenied) as e:
        messages.error(request, str(e))
    return redirect("documents:detail", pk=doc.pk)


@login_required
@require_POST
def revoke_grant_view(request, pk, grant_id):
    doc = get_document_for_manage_or_404(request=request, pk=pk)
    grant = get_object_or_404(AccessGrant, pk=grant_id, document=doc)
    try:
        revoke_access_grant(request=request, grant=grant, reason=request.POST.get("reason", "Revoked by owner"))
        messages.success(request, "Access revoked immediately.")
    except PermissionDenied as e:
        messages.error(request, str(e))
    return redirect("documents:detail", pk=doc.pk)
