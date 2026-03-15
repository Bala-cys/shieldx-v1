"""
monitor/urls.py — REST API + SOC dashboard HTML routes
"""
from django.urls import path
from . import views

# REST API patterns (prefixed with /api/ in root urls.py)
api_patterns = [
    path("events/",                            views.EventListView.as_view(),      name="event-list"),
    path("events/summary/",                    views.event_summary,                name="event-summary"),
    path("events/campaign/",                   views.CampaignAnalysisView.as_view(), name="campaign-analysis"),
    path("events/<int:pk>/explain/",           views.ThreatExplainView.as_view(),  name="threat-explain"),
    path("events/<int:pk>/re-explain/",        views.ReExplainView.as_view(),      name="re-explain"),
    path("ips/blacklist/",                     views.BlacklistView.as_view(),      name="blacklist"),
    path("ips/whitelist/",                     views.WhitelistView.as_view(),      name="whitelist"),
    path("ips/blacklist/<str:ip>/block/",      views.block_ip,                     name="block-ip"),
    path("ips/blacklist/<str:ip>/unblock/",    views.unblock_ip,                   name="unblock-ip"),
    path("ips/whitelist/",                     views.whitelist_ip,                 name="whitelist-ip"),
    path("status/",                            views.engine_status,                name="engine-status"),
]

# SOC Dashboard HTML patterns (prefixed with /monitor/ in root urls.py)
dashboard_patterns = [
    path("",                                   views.dashboard_view,               name="soc-dashboard"),
    path("explain/<int:event_id>/",            views.explain_with_ai,              name="explain-with-ai"),
]

urlpatterns = api_patterns
