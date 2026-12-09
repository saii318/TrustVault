"""URL routes for core views."""
from django.urls import path
from django.views.generic import RedirectView

from . import views

app_name = "core"

urlpatterns = [
    path("", views.home_view, name="home"),
    path("health/", views.health_view, name="health"),
    path("favicon.ico", RedirectView.as_view(url="/static/img/favicon.svg", permanent=False), name="favicon"),
    path("security/threat-monitor/", views.threat_monitor_view, name="threat_monitor"),
    path("security/access-map/", views.access_map_view, name="access_map"),
    path("security/access-map/data/", views.access_map_data_view, name="access_map_data"),
    path("account/emergency-lockdown/", views.emergency_lockdown_view, name="emergency_lockdown"),
]
