"""Document services: upload validation, integrity, download, deletion, and previews."""
from __future__ import annotations

import hmac
import io
import os
import re
import tempfile
import uuid

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import models, transaction
from django.shortcuts import get_object_or_404
from django.utils import timezone

from apps.audit.services import record_audit_event
from apps.documents.models import AccessGrant, Document
from apps.documents.policies import (
    can_delete_document,
    can_download_document,
    can_manage_document,
    can_verify_integrity,
    can_view_document,
)
from apps.documents.storage import safe_delete_stored_file, sha256_for_filefield

ALLOWED_PREVIEW_MIME_TYPES = {"application/pdf"}
ALLOWED_UPLOAD_FORMATS = {
    ".pdf": "application/pdf",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
}
MAX_PDF_PAGES = 500
MAX_IMAGE_PIXELS = 40_000_000


def _sanitize_display_filename(raw_name: str) -> str:
    if not raw_name or "\x00" in raw_name:
        raise ValidationError("Invalid filename.")
    if ".." in raw_name.replace("\\", "/").split("/"):
        raise ValidationError("Unsafe filename path traversal detected.")
    base = os.path.basename(raw_name.replace("\\", "/")).strip()
    base = re.sub(r"[\x00-\x1f\x7f]", "", base)
    if not base:
        raise ValidationError("Filename cannot be empty.")
    return base[:255]


def _validate_and_inspect_upload(uploaded_file) -> tuple[str, str, int]:
    """Validate extension, magic bytes, size, and structure via PyMuPDF / Pillow."""
    max_bytes = getattr(settings, "MAX_DOCUMENT_UPLOAD_BYTES", 20 * 1024 * 1024)
    size = getattr(uploaded_file, "size", 0) or 0
    if size <= 0:
        raise ValidationError("Uploaded file cannot be empty.")
    if size > max_bytes:
        raise ValidationError(f"File exceeds maximum allowed size of {max_bytes // (1024 * 1024)} MB.")

    safe_name = _sanitize_display_filename(getattr(uploaded_file, "name", ""))
    _, ext = os.path.splitext(safe_name)
    ext = ext.lower()
    if ext not in ALLOWED_UPLOAD_FORMATS:
        raise ValidationError("Unsupported file type. Only PDF, PNG, and JPEG files are allowed.")

    uploaded_file.seek(0)
    header = uploaded_file.read(16)
    uploaded_file.seek(0)

    if ext == ".pdf":
        if not header.startswith(b"%PDF-"):
            raise ValidationError("File signature does not match a valid PDF document.")
        import pymupdf

        raw_bytes = uploaded_file.read()
        uploaded_file.seek(0)
        try:
            with pymupdf.open(stream=raw_bytes, filetype="pdf") as pdf:
                page_count = pdf.page_count
                if page_count < 1 or page_count > MAX_PDF_PAGES:
                    raise ValidationError(f"PDF page count ({page_count}) is outside permitted bounds (1-{MAX_PDF_PAGES}).")
        except ValidationError:
            raise
        except Exception as exc:
            raise ValidationError("Corrupted or unreadable PDF document.") from exc
        return safe_name, "application/pdf", page_count

    # PNG / JPEG validation via Pillow with decompression-bomb limit
    if ext == ".png" and not header.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValidationError("File signature does not match a valid PNG image.")
    if ext in {".jpg", ".jpeg"} and not header.startswith(b"\xff\xd8\xff"):
        raise ValidationError("File signature does not match a valid JPEG image.")

    from PIL import Image

    original_max_pixels = Image.MAX_IMAGE_PIXELS
    Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
    try:
        raw_bytes = uploaded_file.read()
        uploaded_file.seek(0)
        with Image.open(io.BytesIO(raw_bytes)) as img:
            img.verify()
        with Image.open(io.BytesIO(raw_bytes)) as img2:
            img2.load()
            expected_fmt = "PNG" if ext == ".png" else "JPEG"
            if img2.format != expected_fmt:
                raise ValidationError("Image format does not match file extension.")
    except ValidationError:
        raise
    except Exception as exc:
        raise ValidationError("Corrupted, oversized, or unsafe image file.") from exc
    finally:
        Image.MAX_IMAGE_PIXELS = original_max_pixels

    return safe_name, ALLOWED_UPLOAD_FORMATS[ext], 0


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


def create_document(*, request, owner, title: str, classification: str, uploaded_file, description: str = "") -> Document:
    if not owner or not owner.is_authenticated:
        raise PermissionDenied("Authentication required.")
    if not uploaded_file:
        raise ValidationError("A document file is required.")

    try:
        safe_name, verified_mime, page_count = _validate_and_inspect_upload(uploaded_file)
    except ValidationError as exc:
        record_audit_event(
            actor=owner,
            action="document.upload_rejected",
            target_type="document",
            target_id="",
            outcome="denied",
            request=request,
            metadata={"reason": str(exc.message if hasattr(exc, "message") else exc)},
        )
        raise

    doc = Document(
        owner=owner,
        title=(title or "").strip() or safe_name,
        description=(description or "").strip(),
        classification=classification or Document.Classification.CONFIDENTIAL,
        original_filename=safe_name,
        file=uploaded_file,
        mime_type=verified_mime,
        size_bytes=getattr(uploaded_file, "size", 0) or 0,
        page_count=page_count,
    )

    try:
        with transaction.atomic():
            doc.save()
            doc.sha256_hash = sha256_for_filefield(doc.file)
            doc.save(update_fields=["sha256_hash", "updated_at"])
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
                    "mime_type": doc.mime_type,
                    "sha256": doc.sha256_hash,
                    "size_bytes": doc.size_bytes,
                    "filename": doc.original_filename,
                },
            )
    except Exception:
        safe_delete_stored_file(doc.file)
        raise

    return doc


def get_document_for_view_or_404(*, request, pk) -> Document:
    doc = get_object_or_404(Document, pk=pk, is_active=True, deleted_at__isnull=True)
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
    doc = get_object_or_404(Document, pk=pk, is_active=True, deleted_at__isnull=True)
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
def verify_document_integrity(*, request, document: Document) -> bool:
    decision = can_verify_integrity(request.user, document)
    _require(
        decision,
        actor=request.user,
        request=request,
        action="document.integrity_denied",
        target_type="document",
        target_id=str(document.pk),
    )
    try:
        actual_hash = sha256_for_filefield(document.file)
        matched = hmac.compare_digest(actual_hash, document.sha256_hash)
    except Exception:
        actual_hash = ""
        matched = False

    document.last_verified_at = timezone.now()
    document.last_integrity_ok = matched
    document.save(update_fields=["last_verified_at", "last_integrity_ok", "updated_at"])

    record_audit_event(
        actor=request.user,
        action="document.integrity_verified" if matched else "document.integrity_failed",
        target_type="document",
        target_id=str(document.pk),
        outcome="success" if matched else "error",
        request=request,
        metadata={"expected_sha256": document.sha256_hash, "actual_sha256": actual_hash, "matched": matched},
    )
    return matched


@transaction.atomic
def prepare_document_download(*, request, pk) -> tuple[Document, object | None, bool]:
    doc = get_object_or_404(Document, pk=pk, is_active=True, deleted_at__isnull=True)
    decision = can_download_document(request.user, doc)
    _require(
        decision,
        actor=request.user,
        request=request,
        action="document.download_denied",
        target_type="document",
        target_id=str(doc.pk),
    )

    try:
        spooled = tempfile.SpooledTemporaryFile(max_size=5 * 1024 * 1024)
        hasher = __import__("hashlib").sha256()
        with doc.file.open("rb") as src:
            for chunk in iter(lambda: src.read(1024 * 1024), b""):
                hasher.update(chunk)
                spooled.write(chunk)
        actual_hash = hasher.hexdigest()
        matched = hmac.compare_digest(actual_hash, doc.sha256_hash)
    except Exception:
        actual_hash = ""
        matched = False
        try:
            spooled.close()
        except Exception:
            pass
        spooled = None

    if not matched or spooled is None:
        if spooled is not None:
            spooled.close()
        doc.last_verified_at = timezone.now()
        doc.last_integrity_ok = False
        doc.save(update_fields=["last_verified_at", "last_integrity_ok", "updated_at"])
        record_audit_event(
            actor=request.user,
            action="document.integrity_failed",
            target_type="document",
            target_id=str(doc.pk),
            outcome="error",
            request=request,
            metadata={"context": "download_blocked", "expected_sha256": doc.sha256_hash, "actual_sha256": actual_hash},
        )
        return doc, None, False

    spooled.seek(0)
    record_audit_event(
        actor=request.user,
        action="document.download_initiated",
        target_type="document",
        target_id=str(doc.pk),
        outcome="success",
        request=request,
        metadata={"filename": doc.original_filename, "mime_type": doc.mime_type, "size_bytes": doc.size_bytes},
    )
    return doc, spooled, True


@transaction.atomic
def delete_document(*, request, document: Document) -> Document:
    decision = can_delete_document(request.user, document)
    _require(
        decision,
        actor=request.user,
        request=request,
        action="document.delete_denied",
        target_type="document",
        target_id=str(document.pk),
    )
    now = timezone.now()
    document.is_active = False
    document.deleted_at = now
    document.deleted_by = request.user
    document.save(update_fields=["is_active", "deleted_at", "deleted_by", "updated_at"])

    AccessGrant.objects.filter(document=document, revoked_at__isnull=True).update(
        revoked_at=now,
        revoked_by=request.user,
        revoke_reason="Document deleted",
    )

    record_audit_event(
        actor=request.user,
        action="document.deleted",
        target_type="document",
        target_id=str(document.pk),
        outcome="success",
        request=request,
        metadata={"title": document.title, "filename": document.original_filename, "sha256": document.sha256_hash},
    )
    transaction.on_commit(lambda: safe_delete_stored_file(document.file))
    return document


@transaction.atomic
def create_access_grant(*, request, document: Document, grantee_email: str, permission: str = AccessGrant.Permission.VIEW_ONLY, expires_at=None) -> AccessGrant:
    decision = can_manage_document(request.user, document)
    _require(decision, actor=request.user, request=request, action="grant.create_denied", target_type="document", target_id=str(document.pk))

    if document.is_deleted:
        raise ValidationError("Cannot share a deleted document.")

    rl_key = f"tv:share_rl:{request.user.pk}"
    count = cache.get(rl_key, 0)
    if count >= 20:
        raise ValidationError("Sharing rate limit exceeded. Please wait before creating more grants.")
    cache.set(rl_key, count + 1, timeout=300)

    email = (grantee_email or "").strip().lower()
    if not email:
        raise ValidationError("Recipient email is required.")
    if email == (document.owner.email or "").strip().lower():
        raise ValidationError("You cannot share a document with yourself.")
    if permission not in AccessGrant.Permission.values:
        raise ValidationError("Invalid permission level.")
    if expires_at is not None:
        if timezone.is_naive(expires_at):
            expires_at = timezone.make_aware(expires_at, timezone.get_current_timezone())
        if expires_at <= timezone.now():
            raise ValidationError("Expiry must be in the future.")

    User = get_user_model()
    recipient = User.objects.filter(email__iexact=email, is_active=True).first()
    recipient_verified = bool(
        recipient
        and (
            not recipient.emailaddress_set.exists()
            or recipient.emailaddress_set.filter(verified=True).exists()
        )
    )
    if not recipient or not recipient_verified:
        record_audit_event(
            actor=request.user,
            action="grant.create_rejected",
            target_type="document",
            target_id=str(document.id),
            outcome="denied",
            request=request,
            metadata={"reason": "recipient_ineligible"},
        )
        raise ValidationError(
            "Unable to grant access to this recipient. Ensure the recipient has an active, verified TrustVault account."
        )

    existing = AccessGrant.objects.filter(document=document, grantee_email__iexact=email, revoked_at__isnull=True).first()
    if existing:
        fields = ["permission", "grantee_user"]
        existing.permission = permission
        existing.grantee_user = recipient
        if expires_at:
            existing.expires_at = expires_at
            fields.append("expires_at")
        existing.save(update_fields=fields)
        grant = existing
        created = False
    else:
        grant = AccessGrant.objects.create(
            document=document,
            granted_by=request.user,
            grantee_email=email,
            grantee_user=recipient,
            permission=permission,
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
        metadata={"document_id": str(document.id), "grantee_email": email, "permission": grant.permission, "expires_at": grant.expires_at.isoformat() if grant.expires_at else None},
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


@transaction.atomic
def execute_emergency_lockdown(*, request, owner) -> dict:
    """Atomically revoke all active outgoing grants on `owner`'s owned documents.

    Idempotent: if zero active outgoing grants exist, performs no writes and
    emits no duplicate state-change audit events.
    """
    if not owner or not getattr(owner, "is_authenticated", False):
        raise PermissionDenied("Authentication required.")

    now = timezone.now()
    active_grants = list(
        AccessGrant.objects.select_for_update()
        .select_related("document")
        .filter(
            document__owner=owner,
            document__is_active=True,
            document__deleted_at__isnull=True,
            revoked_at__isnull=True,
        )
        .filter(models.Q(expires_at__isnull=True) | models.Q(expires_at__gt=now))
        .order_by("document_id", "id")
    )

    if not active_grants:
        return {
            "executed": False,
            "operation_id": None,
            "revoked_grants": 0,
            "affected_documents": 0,
            "unique_recipients": 0,
        }

    operation_id = str(uuid.uuid4())
    reason = f"Emergency Lockdown ({operation_id[:8]})"
    affected_doc_ids = set()
    recipients = set()

    for grant in active_grants:
        grant.revoked_at = now
        grant.revoked_by = owner
        grant.revoke_reason = reason
        grant.save(update_fields=["revoked_at", "revoked_by", "revoke_reason"])
        affected_doc_ids.add(str(grant.document_id))
        recipients.add(grant.grantee_email)
        record_audit_event(
            actor=owner,
            action="grant.revoked",
            target_type="access_grant",
            target_id=str(grant.id),
            outcome="success",
            request=request,
            metadata={
                "document_id": str(grant.document_id),
                "grantee_email": grant.grantee_email,
                "reason": reason,
                "operation_id": operation_id,
            },
        )

    record_audit_event(
        actor=owner,
        action="security.emergency_lockdown",
        target_type="user",
        target_id=str(owner.pk),
        outcome="success",
        request=request,
        metadata={
            "operation_id": operation_id,
            "revoked_grant_count": len(active_grants),
            "affected_document_count": len(affected_doc_ids),
            "unique_recipient_count": len(recipients),
        },
    )

    return {
        "executed": True,
        "operation_id": operation_id,
        "revoked_grants": len(active_grants),
        "affected_documents": len(affected_doc_ids),
        "unique_recipients": len(recipients),
    }


def render_watermarked_page_png(*, document: Document, page_number: int, viewer_label: str) -> bytes:
    """Render a verified PDF page or image as a watermarked PNG. Originals are never served."""
    if document.is_deleted:
        raise ValidationError("Document is unavailable.")
    if document.mime_type not in {"application/pdf", "image/png", "image/jpeg"}:
        raise ValidationError("Preview is not supported for this file type.")
    if page_number < 1:
        raise ValidationError("Invalid page number.")

    import hashlib
    from PIL import Image, ImageDraw, ImageFont

    with document.file.open("rb") as fh:
        data = fh.read()

    if not hmac.compare_digest(hashlib.sha256(data).hexdigest(), document.sha256_hash):
        raise ValidationError("Document integrity check failed; preview blocked.")

    if document.mime_type == "application/pdf":
        import pymupdf

        with pymupdf.open(stream=data, filetype="pdf") as pdf:
            if page_number > pdf.page_count:
                raise ValidationError("Page not found.")
            page = pdf.load_page(page_number - 1)
            pix = page.get_pixmap(matrix=pymupdf.Matrix(1.75, 1.75), alpha=False)
            img = Image.frombytes("RGB", [pix.width, pix.height], pix.samples).convert("RGBA")
    else:
        if page_number != 1:
            raise ValidationError("Page not found.")
        original_max_pixels = Image.MAX_IMAGE_PIXELS
        Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
        try:
            with Image.open(io.BytesIO(data)) as raw_img:
                img = raw_img.convert("RGBA")
                img.thumbnail((2400, 2400))
        finally:
            Image.MAX_IMAGE_PIXELS = original_max_pixels

    overlay = Image.new("RGBA", img.size, (0, 0, 0, 0))
    draw = ImageDraw.Draw(overlay)
    short_id = str(document.id)[:8]
    stamp = f"TRUSTVAULT CONFIDENTIAL | {viewer_label} | {timezone.now().strftime('%Y-%m-%d %H:%M UTC')} | {short_id}"
    try:
        font = ImageFont.load_default()
    except Exception:
        font = None

    step = 260
    for y in range(-img.size[1], img.size[1] * 2, step):
        for x in range(-img.size[0], img.size[0] * 2, step):
            draw.text((x + 1, y + 1), stamp, fill=(11, 17, 32, 85), font=font)
            draw.text((x, y), stamp, fill=(239, 68, 68, 105), font=font)

    footer_h = 36
    draw.rectangle([(0, img.size[1] - footer_h), (img.size[0], img.size[1])], fill=(11, 17, 32, 165))
    draw.text((14, img.size[1] - footer_h + 10), stamp[:140], fill=(248, 250, 252, 230), font=font)

    combined = Image.alpha_composite(img, overlay).convert("RGB")
    out = io.BytesIO()
    combined.save(out, format="PNG", optimize=True)
    return out.getvalue()
