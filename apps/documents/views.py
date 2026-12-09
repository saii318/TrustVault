"""Views for confidential document vault."""
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.cache import cache
from django.core.exceptions import PermissionDenied, ValidationError
from django.core.paginator import Paginator
from django.db import models
from django.http import FileResponse, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from apps.audit.models import AuditEvent
from apps.audit.services import record_audit_event
from apps.documents.forms import AccessGrantForm, DocumentUploadForm
from apps.documents.models import AccessGrant, Document
from apps.documents.policies import _active_grant_for, can_download_document, can_manage_document
from apps.documents.services import (
    create_access_grant,
    create_document,
    delete_document,
    get_document_for_manage_or_404,
    get_document_for_view_or_404,
    prepare_document_download,
    render_watermarked_page_png,
    revoke_access_grant,
    verify_document_integrity,
)

SORT_OPTIONS = {
    "-created_at": "-created_at",
    "created_at": "created_at",
    "title": "title",
    "-size_bytes": "-size_bytes",
}

TYPE_FILTER_MIME = {
    "pdf": "application/pdf",
    "png": "image/png",
    "jpeg": "image/jpeg",
}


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
                    description=form.cleaned_data.get("description", ""),
                    classification=form.cleaned_data["classification"],
                    uploaded_file=form.cleaned_data["file"],
                )
                messages.success(request, "Document uploaded and hashed securely.")
                return redirect("documents:detail", pk=doc.pk)
            except (ValidationError, PermissionDenied) as exc:
                messages.error(request, str(exc.message if hasattr(exc, "message") else exc))

    q = (request.GET.get("q") or "").strip()
    file_type = (request.GET.get("type") or "all").strip().lower()
    sort_key = (request.GET.get("sort") or "-created_at").strip()
    order_by = SORT_OPTIONS.get(sort_key, "-created_at")

    owned_qs = Document.objects.filter(owner=request.user, is_active=True, deleted_at__isnull=True)
    if q:
        owned_qs = owned_qs.filter(models.Q(title__icontains=q) | models.Q(original_filename__icontains=q))
    if file_type in TYPE_FILTER_MIME:
        owned_qs = owned_qs.filter(mime_type=TYPE_FILTER_MIME[file_type])
    owned_qs = owned_qs.order_by(order_by)

    paginator = Paginator(owned_qs, 10)
    owned_page = paginator.get_page(request.GET.get("page"))

    shared = (
        Document.objects.select_related("owner")
        .filter(
            is_active=True,
            deleted_at__isnull=True,
            access_grants__grantee_email__iexact=request.user.email,
            access_grants__revoked_at__isnull=True,
        )
        .filter(models.Q(access_grants__expires_at__isnull=True) | models.Q(access_grants__expires_at__gt=timezone.now()))
        .exclude(owner=request.user)
        .distinct()
        .order_by("-created_at")
    )
    return render(
        request,
        "documents/vault.html",
        {
            "form": form,
            "owned_page": owned_page,
            "owned_documents": owned_page.object_list,
            "shared_documents": shared,
            "search_query": q,
            "file_type": file_type,
            "sort_key": sort_key if sort_key in SORT_OPTIONS else "-created_at",
        },
    )


@login_required
@require_GET
def document_detail_view(request, pk):
    doc = get_document_for_view_or_404(request=request, pk=pk)
    can_manage = can_manage_document(request.user, doc).allowed
    can_download = can_download_document(request.user, doc).allowed

    if doc.owner_id == request.user.id:
        viewer_permission = "Owner"
    elif request.user.is_staff or request.user.is_superuser:
        viewer_permission = "Administrator"
    else:
        grant = _active_grant_for(request.user, doc)
        viewer_permission = grant.get_permission_display() if grant else "Authorized"

    grants = list(doc.access_grants.select_related("granted_by", "revoked_by").order_by("-created_at")) if can_manage else []
    active_grant_count = sum(1 for g in grants if g.status == AccessGrant.Status.ACTIVE)
    expired_grant_count = sum(1 for g in grants if g.status == AccessGrant.Status.EXPIRED)
    revoked_grant_count = sum(1 for g in grants if g.status == AccessGrant.Status.REVOKED)

    doc_events = (
        AuditEvent.objects.filter(target_type="document", target_id=str(doc.id))
        .order_by("-chain_index", "-created_at")[:8]
        if can_manage
        else []
    )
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
    total_pages = doc.page_count if doc.mime_type == "application/pdf" else 1
    return render(
        request,
        "documents/detail.html",
        {
            "document": doc,
            "grants": grants,
            "grant_form": grant_form,
            "can_manage": can_manage,
            "can_download": can_download,
            "viewer_permission": viewer_permission,
            "active_grant_count": active_grant_count,
            "expired_grant_count": expired_grant_count,
            "revoked_grant_count": revoked_grant_count,
            "doc_events": doc_events,
            "total_pages": total_pages,
            "page_range": range(1, total_pages + 1),
        },
    )


@login_required
@require_GET
def document_download_view(request, pk):
    doc, fh, integrity_ok = prepare_document_download(request=request, pk=pk)
    if not integrity_ok or fh is None:
        messages.error(request, "Document integrity verification failed; download blocked.")
        return redirect("documents:detail", pk=pk)

    resp = FileResponse(fh, as_attachment=True, filename=doc.original_filename, content_type=doc.mime_type)
    resp["X-Content-Type-Options"] = "nosniff"
    resp["Cache-Control"] = "private, no-store, max-age=0"
    resp["Accept-Ranges"] = "none"
    return resp


@login_required
@require_POST
def document_verify_integrity_view(request, pk):
    doc = get_document_for_manage_or_404(request=request, pk=pk)
    matched = verify_document_integrity(request=request, document=doc)
    if matched:
        messages.success(request, "SHA-256 integrity verified: stored file matches original fingerprint.")
    else:
        messages.error(request, "INTEGRITY ALERT: stored file hash does not match original SHA-256 fingerprint.")
    return redirect("documents:detail", pk=doc.pk)


@login_required
@require_http_methods(["GET", "POST"])
def document_delete_view(request, pk):
    doc = get_document_for_manage_or_404(request=request, pk=pk)
    if request.method == "POST":
        title = doc.title
        delete_document(request=request, document=doc)
        messages.success(request, f"Document '{title}' deleted and all active access grants revoked.")
        return redirect("documents:vault")
    return render(request, "documents/confirm_delete.html", {"document": doc})


@login_required
@require_GET
def document_preview_page_view(request, pk, page: int):
    doc = get_document_for_view_or_404(request=request, pk=pk)
    rl_key = f"tv:render_rl:{request.user.pk}"
    count = cache.get(rl_key, 0)
    if count >= 120:
        return HttpResponse("Preview rate limit exceeded.", status=429)
    cache.set(rl_key, count + 1, timeout=60)
    try:
        png = render_watermarked_page_png(
            document=doc,
            page_number=page,
            viewer_label=request.user.email,
        )
    except ValidationError as exc:
        return HttpResponse(str(exc), status=400)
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
    if form.is_valid():
        try:
            create_access_grant(
                request=request,
                document=doc,
                grantee_email=form.cleaned_data["grantee_email"],
                permission=form.cleaned_data["permission"],
                expires_at=form.cleaned_data.get("expires_at"),
            )
            messages.success(request, "Access grant saved.")
        except (ValidationError, PermissionDenied) as exc:
            messages.error(request, str(exc))
    else:
        messages.error(request, "Invalid access grant details.")
    return redirect("documents:detail", pk=doc.pk)


@login_required
@require_POST
def revoke_grant_view(request, pk, grant_id):
    doc = get_document_for_manage_or_404(request=request, pk=pk)
    grant = get_object_or_404(AccessGrant, pk=grant_id, document=doc)
    revoke_access_grant(request=request, grant=grant, reason=request.POST.get("reason", "Revoked by owner/admin"))
    messages.success(request, f"Access immediately revoked for {grant.grantee_email}.")
    return redirect("documents:detail", pk=doc.pk)
