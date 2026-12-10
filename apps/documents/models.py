"""Confidential document models."""

import os
import uuid

from django.conf import settings
from django.db import models
from django.utils import timezone

from apps.documents.storage import generate_storage_key, get_private_storage


def document_upload_to(instance, filename: str) -> str:
    """Assign a randomized UUID storage key; never trust client filenames."""

    if getattr(instance, "storage_key", ""):
        return instance.storage_key

    _, ext = os.path.splitext(filename or "")

    if ext.lower() not in {".pdf", ".png", ".jpg", ".jpeg"}:
        ext = ".bin"

    key = generate_storage_key(ext)
    instance.storage_key = key

    return key


class Document(models.Model):

    class Classification(models.TextChoices):
        CONFIDENTIAL = "confidential", "Confidential"
        RESTRICTED = "restricted", "Restricted"
        INTERNAL = "internal", "Internal"

    id = models.UUIDField(
        primary_key=True,
        default=uuid.uuid4,
        editable=False,
    )

    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="owned_documents",
    )

    title = models.CharField(max_length=255)

    description = models.TextField(
        blank=True,
        default="",
    )

    classification = models.CharField(
        max_length=32,
        choices=Classification.choices,
        default=Classification.CONFIDENTIAL,
    )

    original_filename = models.CharField(max_length=255)

    storage_key = models.CharField(
        max_length=255,
        unique=True,
        null=True,
        blank=True,
        default=None,
    )

    file = models.FileField(
        upload_to=document_upload_to,
        storage=get_private_storage,
    )

    mime_type = models.CharField(
        max_length=127,
        default="application/pdf",
    )

    size_bytes = models.BigIntegerField(default=0)

    sha256_hash = models.CharField(
        max_length=64,
        db_index=True,
    )

    page_count = models.PositiveIntegerField(default=0)

    last_verified_at = models.DateTimeField(
        null=True,
        blank=True,
    )

    last_integrity_ok = models.BooleanField(
        null=True,
        blank=True,
    )

    is_active = models.BooleanField(default=True)

    deleted_at = models.DateTimeField(
        null=True,
        blank=True,
        db_index=True,
    )

    deleted_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="documents_deleted",
    )

    created_at = models.DateTimeField(auto_now_add=True)

    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "documents_document"
        ordering = ["-created_at"]

        indexes = [
            models.Index(fields=["owner", "-created_at"]),
            models.Index(fields=["sha256_hash"]),
        ]

    @property
    def is_deleted(self) -> bool:
        return self.deleted_at is not None or not self.is_active

    def __str__(self) -> str:
        return f"{self.title} ({self.pk})"


class AccessGrant(models.Model):

    class Permission(models.TextChoices):
        VIEW_ONLY = "view_only", "View only"
        DOWNLOAD = "download", "View & Download"

    class Status(models.TextChoices):
        ACTIVE = "active", "Active"
        REVOKED = "revoked", "Revoked"
        EXPIRED = "expired", "Expired"

    id = models.UUIDField(
        primary_key=True,
        default=uuid.uuid4,
        editable=False,
    )

    document = models.ForeignKey(
        Document,
        on_delete=models.CASCADE,
        related_name="access_grants",
    )

    granted_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="grants_created",
    )

    grantee_email = models.EmailField(max_length=254)

    grantee_user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="grants_received",
    )

    permission = models.CharField(
        max_length=32,
        choices=Permission.choices,
        default=Permission.VIEW_ONLY,
    )

    expires_at = models.DateTimeField(
        null=True,
        blank=True,
    )

    revoked_at = models.DateTimeField(
        null=True,
        blank=True,
    )

    revoked_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="grants_revoked",
    )

    revoke_reason = models.CharField(
        max_length=255,
        blank=True,
        default="",
    )

    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "documents_accessgrant"
        ordering = ["-created_at"]

        indexes = [
            models.Index(fields=["document", "grantee_email"]),
            models.Index(fields=["grantee_email", "-created_at"]),
            models.Index(fields=["expires_at"]),
        ]

        constraints = [
            models.UniqueConstraint(
                fields=["document", "grantee_email"],
                condition=models.Q(revoked_at__isnull=True),
                name="documents_unique_active_grant_per_email",
            ),
        ]

    def clean_email(self) -> str:
        return (self.grantee_email or "").strip().lower()

    def save(self, *args, **kwargs):
        self.grantee_email = self.clean_email()
        super().save(*args, **kwargs)

    @property
    def is_revoked(self) -> bool:
        return self.revoked_at is not None

    @property
    def is_expired(self) -> bool:
        return (
            self.expires_at is not None
            and self.expires_at <= timezone.now()
        )

    @property
    def is_effective(self) -> bool:
        return not self.is_revoked and not self.is_expired

    @property
    def status(self) -> str:
        if self.is_revoked:
            return self.Status.REVOKED

        if self.is_expired:
            return self.Status.EXPIRED

        return self.Status.ACTIVE

    def __str__(self) -> str:
        return f"{self.document_id} -> {self.grantee_email} ({self.status})"