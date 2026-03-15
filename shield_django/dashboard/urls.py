"""ShieldX Dashboard — URL patterns."""
from django.urls import path
from . import views

urlpatterns = [
    path("",          views.index,          name="dashboard-index"),
    path("events/",   views.events,         name="dashboard-events"),
    path("ips/",      views.ip_management,  name="dashboard-ips"),
    path("settings/", views.settings_view,  name="dashboard-settings"),
]
