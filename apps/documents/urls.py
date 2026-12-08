"""URL routes for documents app."""
from django.urls import path

from . import views

app_name = "documents"

urlpatterns = [
    path("vault/", views.vault_view, name="vault"),
    path("documents/<uuid:pk>/", views.document_detail_view, name="detail"),
    path("documents/<uuid:pk>/download/", views.document_download_view, name="download"),
    path("documents/<uuid:pk>/verify/", views.document_verify_integrity_view, name="verify"),
    path("documents/<uuid:pk>/delete/", views.document_delete_view, name="delete"),
    path("documents/<uuid:pk>/pages/<int:page>/", views.document_preview_page_view, name="page"),
    path("documents/<uuid:pk>/share/", views.create_grant_view, name="grant_create"),
    path("documents/<uuid:pk>/grants/<uuid:grant_id>/revoke/", views.revoke_grant_view, name="grant_revoke"),
]
