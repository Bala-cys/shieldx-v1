"""ShieldX root URL configuration."""
from django.contrib import admin
from django.urls import include, path
from monitor.views import dashboard_view, explain_with_ai

urlpatterns = [
    path("admin/", admin.site.urls),
    path("api/",   include("monitor.urls")),
    path("",       include("dashboard.urls")),
    # SOC Dashboard (new module)
    path("monitor/",           dashboard_view,  name="soc-dashboard"),
    path("monitor/explain/<int:event_id>/", explain_with_ai, name="explain-with-ai"),
]
