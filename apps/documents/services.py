"""Document services: upload, sharing, revocation, and secure previews."""
from __future__ import annotations

import io

from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.shortcuts import get_object_or_404
from django.utils import timezone

from apps.audit.services import record_audit_event
from apps.documents.models import AccessGrant, Document
from apps.documents.policies import can_manage_document, can_view_document
from apps.documents.storage import sha256_for_filefield


ALLOWED_PREVIEW_MIME_TYPES = {"application/pdf"}


def _client_ip(request) -> str | None:
    forwarded = (request.META.get("HTTP_X_FORWARDED_FOR") or "").split(",")[0].strip()
    return forwarded or request.META.get("REMOTE_ADDR")


def _require(decision, *, actor=None, request=None, action: str, target_type: str, target_id: str = "", metadata=None):
    if decision.allowed:
        return
    record_audit_event(
        actor=actor,
        action=action,
        target_type=target_type,
        target_id=target_id,
        outcome="denied",
        request=request,
        metadata={**(metadata or {}), "reason": decision.reason, "policy_code": decision.policy_code},
    )
    raise PermissionDenied(decision.reason)


@transaction.atomic
def create_document(*, request, owner, title: str, classification: str, uploaded_file) -> Document:
    if not owner or not owner.is_authenticated:
        raise PermissionDenied("Authentication required.")
    if not uploaded_file:
        raise ValidationError("A document file is required.")
    mime_type = getattr(uploaded_file, "content_type", "") or "application/octet-stream"
    if mime_type not in ALLOWED_PREVIEW_MIME_TYPES:
        raise ValidationError("Only PDF documents are supported in this phase.")

    doc = Document(
        owner=owner,
        title=(title or "").strip() or getattr(uploaded_file, "name", "Untitled"),
        classification=classification or Document.Classification.CONFIDENTIAL,
        original_filename=getattr(uploaded_file, "name", "document.pdf"),
        file=uploaded_file,
        mime_type=mime_type,
        size_bytes=getattr(uploaded_file, "size", 0) or 0,
    )
    # Save first so storage backend can persist and hash from storage.
    doc.save()
    doc.sha256_hash = sha256_for_filefield(doc.file)
    doc.page_count = _safe_pdf_page_count(doc)
    doc.save(update_fields=["sha256_hash", "page_count", "updated_at"])

    record_audit_event(
        actor=owner,
        action="document.uploaded",
        target_type="document",
        target_id=str(doc.id),
        outcome="success",
        request=request,
        metadata={
            "title": doc.title,
            "classification": doc.classification,
            "sha256": doc.sha256_hash,
            "size_bytes": doc.size_bytes,
            "filename": doc.original_filename,
        },
    )
    return doc


def _safe_pdf_page_count(doc: Document) -> int:
    try:
        import pymupdf

        with doc.file.open("rb") as fh:
            data = fh.read()
        with pymupdf.open(stream=data, filetype="pdf") as pdf:
            return pdf.page_count
    except Exception:
        return 0


def get_document_for_view_or_404(*, request, pk) -> Document:
    doc = get_object_or_404(Document, pk=pk)
    decision = can_view_document(request.user, doc)
    _require(
        decision,
        actor=request.user,
        request=request,
        action="document.view_denied",
        target_type="document",
        target_id=str(doc.pk),
        metadata={"path": request.path},
    )
    return doc


def get_document_for_manage_or_404(*, request, pk) -> Document:
    doc = get_object_or_404(Document, pk=pk)
    decision = can_manage_document(request.user, doc)
    _require(
        decision,
        actor=request.user,
        request=request,
        action="document.manage_denied",
        target_type="document",
        target_id=str(doc.pk),
        metadata={"path": request.path},
    )
    return doc


@transaction.atomic
def create_access_grant(*, request, document: Document, grantee_email: str, expires_at=None) -> AccessGrant:
    decision = can_manage_document(request.user, document)
    _require(decision, actor=request.user, request=request, action="grant.create_denied", target_type="document", target_id=str(document.pk))

    email = (grantee_email or "").strip().lower()
    if not email:
        raise ValidationError("Recipient email is required.")
    if expires_at and expires_at <= timezone.now():
        raise ValidationError("Expiry must be in the future.")

    existing = AccessGrant.objects.filter(document=document, grantee_email__iexact=email, revoked_at__isnull=True).first()
    if existing:
        if expires_at:
            existing.expires_at = expires_at
            existing.save(update_fields=["expires_at"])
        grant = existing
        created = False
    else:
        grant = AccessGrant.objects.create(
            document=document,
            granted_by=request.user,
            grantee_email=email,
            expires_at=expires_at,
        )
        created = True

    record_audit_event(
        actor=request.user,
        action="grant.created" if created else "grant.updated",
        target_type="access_grant",
        target_id=str(grant.id),
        outcome="success",
        request=request,
        metadata={"document_id": str(document.id), "grantee_email": email, "expires_at": grant.expires_at.isoformat() if grant.expires_at else None},
    )
    return grant


@transaction.atomic
def revoke_access_grant(*, request, grant: AccessGrant, reason: str = "") -> AccessGrant:
    decision = can_manage_document(request.user, grant.document)
    _require(decision, actor=request.user, request=request, action="grant.revoke_denied", target_type="access_grant", target_id=str(grant.pk))
    if grant.revoked_at:
        return grant
    grant.revoked_at = timezone.now()
    grant.revoked_by = request.user
    grant.revoke_reason = (reason or "")[:255]
    grant.save(update_fields=["revoked_at", "revoked_by", "revoke_reason"])
    record_audit_event(
        actor=request.user,
        action="grant.revoked",
        target_type="access_grant",
        target_id=str(grant.id),
        outcome="success",
        request=request,
        metadata={"document_id": str(grant.document_id), "grantee_email": grant.grantee_email, "reason": grant.revoke_reason},
    )
    return grant


def render_watermarked_page_png(*, document: Document, page_number: int, viewer_label: str) -> bytes:
    """Render a PDF page to PNG with a visible watermark. Originals are never served."""
    if document.mime_type not in ALLOWED_PREVIEW_MIME_TYPES:
        raise ValidationError("Preview is only supported for PDF documents.")
    if page_number < 1:
        raise ValidationError("Invalid page number.")

    import pymupdf
    from PIL import Image, ImageDraw, ImageFont

    with document.file.open("rb") as fh:
        data = fh.read()
    with pymupdf.open(stream=data, filetype="pdf") as pdf:
        if page_number > pdf.page_count:
            raise ValidationError("Page not found.")
        page = pdf.load_page(page_number - 1)
        pix = page.get_pixmap(matrix=pymupdf.Matrix(2, 2), alpha=False)
        img = Image.frombytes("RGB", [pix.width, pix.height], pix.samples).convert("RGBA")

    overlay = Image.new("RGBA", img.size, (0, 0, 0, 0))
    draw = ImageDraw.Draw(overlay)
    stamp = f"TRUSTVAULT CONFIDENTIAL  {viewer_label}  {timezone.now().strftime('%Y-%m-%d %H:%M UTC')}"
    try:
        font = ImageFont.load_default()
    except Exception:
        font = None

    # Diagonal watermark pattern
    step = 280
    for y in range(-img.size[1], img.size[1] * 2, step):
        for x in range(-img.size[0], img.size[0] * 2, step):
            draw.text((x, y), stamp, fill=(239, 68, 68, 55), font=font)

    # Footer watermark bar
    footer_h = 36
    draw.rectangle([(0, img.size[1] - footer_h), (img.size[0], img.size[1])], fill=(11, 17, 32, 150))
    draw.text((14, img.size[1] - footer_h + 10), stamp[:140], fill=(248, 250, 252, 220), font=font)

    combined = Image.alpha_composite(img, overlay).convert("RGB")
    out = io.BytesIO()
    combined.save(out, format="PNG", optimize=True)
    return out.getvalue()
