"""
ShieldX Monitor — Django Admin registrations
"""
from django.contrib import admin
from .models import DetectionEvent, IPReputation


@admin.register(DetectionEvent)
class DetectionEventAdmin(admin.ModelAdmin):
    list_display  = ("timestamp", "src_ip", "dst_ip", "attack_type", "action_taken", "protocol")
    list_filter   = ("attack_type", "action_taken", "protocol")
    search_fields = ("src_ip", "dst_ip")
    readonly_fields = ("timestamp",)
    ordering      = ("-timestamp",)


@admin.register(IPReputation)
class IPReputationAdmin(admin.ModelAdmin):
    list_display  = ("ip", "status", "offense_count", "added_at", "updated_at")
    list_filter   = ("status",)
    search_fields = ("ip",)
    ordering      = ("-added_at",)
