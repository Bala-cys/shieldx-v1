"""ShieldX Dashboard — Views"""
from django.shortcuts import render
from django.db.models import Count
from monitor.models import DetectionEvent, IPReputation


def index(request):
    """Main dashboard — stats + recent events."""
    stats = {
        "total_events":    DetectionEvent.objects.count(),
        "blocked_events":  DetectionEvent.objects.filter(action_taken="BLOCKED").count(),
        "flagged_events":  DetectionEvent.objects.filter(action_taken="FLAGGED").count(),
        "blacklisted_ips": IPReputation.objects.filter(status="blacklisted").count(),
        "whitelisted_ips": IPReputation.objects.filter(status="whitelisted").count(),
    }
    recent_events = DetectionEvent.objects.all()[:20]
    attack_summary = list(
        DetectionEvent.objects
        .values("attack_type")
        .annotate(count=Count("id"))
        .order_by("-count")
    )
    return render(request, "dashboard/index.html", {
        "stats": stats,
        "recent_events": recent_events,
        "attack_summary": attack_summary,
    })


def events(request):
    """Events list with filters."""
    qs = DetectionEvent.objects.all()
    src_ip      = request.GET.get("src_ip", "").strip()
    attack_type = request.GET.get("attack_type", "").strip()
    action      = request.GET.get("action", "").strip()
    if src_ip:
        qs = qs.filter(src_ip__icontains=src_ip)
    if attack_type:
        qs = qs.filter(attack_type=attack_type)
    if action:
        qs = qs.filter(action_taken=action)
    return render(request, "dashboard/events.html", {
        "events": qs[:200],
        "src_ip": src_ip,
        "attack_type": attack_type,
        "action": action,
        "attack_choices": DetectionEvent.ATTACK_CHOICES,
        "action_choices": DetectionEvent.ACTION_CHOICES,
    })


def ip_management(request):
    """Blacklist / Whitelist management."""
    error = None
    success = None

    if request.method == "POST":
        action = request.POST.get("action")
        ip     = request.POST.get("ip", "").strip()
        import ipaddress
        try:
            validated = str(ipaddress.ip_address(ip))
        except ValueError:
            error = f"Invalid IP address: {ip!r}"
            validated = None

        if validated:
            if action == "block":
                IPReputation.objects.update_or_create(
                    ip=validated,
                    defaults={"status": "blacklisted", "notes": "Manually blocked via dashboard"},
                )
                success = f"{validated} added to blacklist."
            elif action == "unblock":
                IPReputation.objects.filter(ip=validated, status="blacklisted").delete()
                success = f"{validated} removed from blacklist."
            elif action == "whitelist":
                IPReputation.objects.update_or_create(
                    ip=validated,
                    defaults={"status": "whitelisted", "notes": "Added via dashboard"},
                )
                success = f"{validated} added to whitelist."
            elif action == "unwhitelist":
                IPReputation.objects.filter(ip=validated, status="whitelisted").delete()
                success = f"{validated} removed from whitelist."

    blacklist = IPReputation.objects.filter(status="blacklisted")
    whitelist = IPReputation.objects.filter(status="whitelisted")
    return render(request, "dashboard/ips.html", {
        "blacklist": blacklist,
        "whitelist": whitelist,
        "error": error,
        "success": success,
    })


def settings_view(request):
    """Settings / config page."""
    from django.conf import settings as django_settings
    config = getattr(django_settings, "SHIELDX_DEFAULTS", {})
    return render(request, "dashboard/settings.html", {"config": config})
