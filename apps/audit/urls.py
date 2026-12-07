"""URL routes for audit app."""
from django.urls import path

from . import views

app_name = "audit"

urlpatterns = [
    path("security/ledger/", views.audit_log_view, name="ledger"),
]
