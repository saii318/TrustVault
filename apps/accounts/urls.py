"""URL routes for TrustVault accounts."""
from django.urls import path

from . import views

app_name = "accounts"

urlpatterns = [
    path("settings/", views.account_settings_view, name="settings"),
]
