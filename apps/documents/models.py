"""Confidential document models."""
import uuid

from django.conf import settings
from django.db import models
from django.utils import timezone

from apps.documents.storage import private_storage


class Document(models.Model):
    class Classification(models.TextChoices):
        CONFIDENTIAL = "confidential", "Confidential"
        RESTRICTED = "restricted", "Restricted"
        INTERNAL = "internal", "Internal"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="owned_documents",
    )
    title = models.CharField(max_length=255)
    classification = models.CharField(
        max_length=32,
        choices=Classification.choices,
        default=Classification.CONFIDENTIAL,
    )
    original_filename = models.CharField(max_length=255)
    file = models.FileField(upload_to="documents/%Y/%m/", storage=private_storage)
    mime_type = models.CharField(max_length=127, default="application/pdf")
    size_bytes = models.BigIntegerField(default=0)
    sha256_hash = models.CharField(max_length=64, db_index=True)
    page_count = models.PositiveIntegerField(default=0)
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "documents_document"
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["owner", "-created_at"]),
            models.Index(fields=["sha256_hash"]),
        ]

    def __str__(self) -> str:
        return f"{self.title} ({self.pk})"


class AccessGrant(models.Model):
    class Permission(models.TextChoices):
        VIEW_ONLY = "view_only", "View only"

    class Status(models.TextChoices):
        ACTIVE = "active", "Active"
        REVOKED = "revoked", "Revoked"
        EXPIRED = "expired", "Expired"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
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
    expires_at = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    revoked_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="grants_revoked",
    )
    revoke_reason = models.CharField(max_length=255, blank=True, default="")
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
        return bool(self.expires_at and self.expires_at <= timezone.now())

    @property
    def is_effective(self) -> bool:
        return (not self.is_revoked) and (not self.is_expired)

    @property
    def status(self) -> str:
        if self.is_revoked:
            return self.Status.REVOKED
        if self.is_expired:
            return self.Status.EXPIRED
        return self.Status.ACTIVE

    def __str__(self) -> str:
        return f"{self.grantee_email} -> {self.document_id} ({self.status})"
