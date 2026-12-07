"""URL routes for documents app."""
from django.urls import path

from . import views

app_name = "documents"

urlpatterns = [
    path("vault/", views.vault_view, name="vault"),
    path("documents/<uuid:pk>/", views.document_detail_view, name="detail"),
    path("documents/<uuid:pk>/pages/<int:page>/", views.document_preview_page_view, name="page"),
    path("documents/<uuid:pk>/share/", views.create_grant_view, name="grant_create"),
    path("documents/<uuid:pk>/grants/<uuid:grant_id>/revoke/", views.revoke_grant_view, name="grant_revoke"),
]
