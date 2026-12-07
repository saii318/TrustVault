"""Admin for documents."""
from django.contrib import admin

from .models import AccessGrant, Document


@admin.register(Document)
class DocumentAdmin(admin.ModelAdmin):
    list_display = ("title", "owner", "classification", "created_at", "sha256_hash")
    search_fields = ("title", "owner__email", "original_filename", "sha256_hash")
    list_filter = ("classification", "is_active")


@admin.register(AccessGrant)
class AccessGrantAdmin(admin.ModelAdmin):
    list_display = ("document", "grantee_email", "permission", "expires_at", "revoked_at", "created_at")
    search_fields = ("grantee_email", "document__title", "document__owner__email")
    list_filter = ("permission",)
