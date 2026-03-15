"""
monitor/views.py — REST API layer + SOC Dashboard views
"""
import ipaddress
import json
import logging
import threading

from django.db.models import Count
from django.conf import settings
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, render
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_http_methods
from rest_framework import status
from rest_framework.decorators import api_view
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework.generics import ListAPIView

from .models import DetectionEvent, IPReputation, NetworkEvent, AIAnalysis
from .serializers import DetectionEventSerializer, IPReputationSerializer
from .llm_explainer import explain_threat, explain_campaign, _is_error_response

logger = logging.getLogger(__name__)

# ──────────────────────────────────────────────────────────────────────
# REST API — Events
# ──────────────────────────────────────────────────────────────────────

class EventListView(ListAPIView):
    """GET /api/events/ — paginated, filterable list of detection events."""
    serializer_class = DetectionEventSerializer

    def get_queryset(self):
        qs = DetectionEvent.objects.all()
        src_ip      = self.request.query_params.get("src_ip")
        attack_type = self.request.query_params.get("attack_type")
        action      = self.request.query_params.get("action")
        if src_ip:
            qs = qs.filter(src_ip=src_ip)
        if attack_type:
            qs = qs.filter(attack_type=attack_type)
        if action:
            qs = qs.filter(action_taken=action)
        return qs


@api_view(["GET"])
def event_summary(request):
    """GET /api/events/summary/ — aggregate counts by attack type."""
    data = (
        DetectionEvent.objects
        .values("attack_type")
        .annotate(total_events=Count("id"), unique_ips=Count("src_ip", distinct=True))
        .order_by("-total_events")
    )
    return Response(list(data))


# ──────────────────────────────────────────────────────────────────────
# REST API — IP Reputation
# ──────────────────────────────────────────────────────────────────────

def _validate_ip(ip: str):
    try:
        return str(ipaddress.ip_address(ip))
    except ValueError:
        return None


class BlacklistView(ListAPIView):
    """GET /api/ips/blacklist/ — all blacklisted IPs."""
    serializer_class = IPReputationSerializer

    def get_queryset(self):
        return IPReputation.objects.filter(status="blacklisted")


class WhitelistView(ListAPIView):
    """GET /api/ips/whitelist/ — all whitelisted IPs."""
    serializer_class = IPReputationSerializer

    def get_queryset(self):
        return IPReputation.objects.filter(status="whitelisted")


@api_view(["POST"])
def block_ip(request, ip):
    """POST /api/ips/blacklist/<ip>/block/"""
    validated = _validate_ip(ip)
    if not validated:
        return Response({"error": f"Invalid IP: {ip}"}, status=status.HTTP_400_BAD_REQUEST)
    obj, created = IPReputation.objects.update_or_create(
        ip=validated,
        defaults={"status": "blacklisted", "notes": "Manually blocked via API"},
    )
    return Response(
        IPReputationSerializer(obj).data,
        status=status.HTTP_201_CREATED if created else status.HTTP_200_OK,
    )


@api_view(["DELETE"])
def unblock_ip(request, ip):
    """DELETE /api/ips/blacklist/<ip>/unblock/"""
    validated = _validate_ip(ip)
    if not validated:
        return Response({"error": f"Invalid IP: {ip}"}, status=status.HTTP_400_BAD_REQUEST)
    deleted, _ = IPReputation.objects.filter(ip=validated, status="blacklisted").delete()
    if deleted:
        return Response({"message": f"{validated} unblocked."})
    return Response({"error": "IP not found in blacklist."}, status=status.HTTP_404_NOT_FOUND)


@api_view(["POST"])
def whitelist_ip(request):
    """POST /api/ips/whitelist/"""
    ip = request.data.get("ip", "").strip()
    validated = _validate_ip(ip)
    if not validated:
        return Response({"error": f"Invalid IP: {ip}"}, status=status.HTTP_400_BAD_REQUEST)
    obj, created = IPReputation.objects.update_or_create(
        ip=validated,
        defaults={"status": "whitelisted", "notes": "Added via API"},
    )
    return Response(
        IPReputationSerializer(obj).data,
        status=status.HTTP_201_CREATED if created else status.HTTP_200_OK,
    )


@api_view(["GET"])
def engine_status(request):
    """GET /api/status/ — engine config + statistics."""
    defaults = getattr(settings, "SHIELDX_DEFAULTS", {})
    return Response({
        "engine":    "ShieldX",
        "version":   "2.0.0-django",
        "llm_model": "llama3.2:1b (CPU)",
        "config":    defaults,
        "stats": {
            "total_events":    DetectionEvent.objects.count(),
            "blocked_events":  DetectionEvent.objects.filter(action_taken="BLOCKED").count(),
            "flagged_events":  DetectionEvent.objects.filter(action_taken="FLAGGED").count(),
            "blacklisted_ips": IPReputation.objects.filter(status="blacklisted").count(),
            "whitelisted_ips": IPReputation.objects.filter(status="whitelisted").count(),
            "llm_explained":   DetectionEvent.objects.exclude(llm_explanation=None).count(),
        },
    })


# ──────────────────────────────────────────────────────────────────────
# REST API — LLM Threat Explainability (Non-blocking)
# ──────────────────────────────────────────────────────────────────────

_explaining_pks: set = set()
_campaign_running: bool = False


def _event_to_dict(event: DetectionEvent) -> dict:
    return {
        "id":           event.pk,
        "src_ip":       event.src_ip,
        "dst_ip":       event.dst_ip,
        "attack_type":  event.attack_type,
        "protocol":     event.protocol,
        "packet_count": event.packet_count,
        "action_taken": event.action_taken,
        "message":      event.message,
        "timestamp":    str(event.timestamp),
    }


def _save_explanation(pk: int, explanation: dict) -> None:
    mitre_id   = explanation.get("mitre_attack_id", "")
    mitre_name = explanation.get("mitre_attack_name", "")
    mitre      = f"{mitre_id} - {mitre_name}".strip(" -") if (mitre_id or mitre_name) else ""
    DetectionEvent.objects.filter(pk=pk).update(
        llm_explanation=json.dumps(explanation, ensure_ascii=False),
        auto_severity=explanation.get("severity", ""),
        mitre_attack=mitre,
    )


def _run_background_explain(pk: int, clear_first: bool = False) -> None:
    global _explaining_pks
    try:
        event = DetectionEvent.objects.get(pk=pk)
    except DetectionEvent.DoesNotExist:
        _explaining_pks.discard(pk)
        return
    if clear_first:
        DetectionEvent.objects.filter(pk=pk).update(
            llm_explanation=None, auto_severity="", mitre_attack=""
        )
    explanation = explain_threat(_event_to_dict(event))
    if not _is_error_response(explanation):
        try:
            _save_explanation(pk, explanation)
        except Exception as exc:  # noqa: BLE001
            logger.exception("Save failed pk=%s: %s", pk, exc)
    _explaining_pks.discard(pk)


class ThreatExplainView(APIView):
    """GET /api/events/<id>/explain/ — returns immediately (never blocks on LLM)."""

    def get(self, request, pk: int):
        try:
            event = DetectionEvent.objects.get(pk=pk)
        except DetectionEvent.DoesNotExist:
            return Response({"error": f"Event {pk} not found."}, status=status.HTTP_404_NOT_FOUND)
        if event.llm_explanation:
            try:
                explanation = json.loads(event.llm_explanation)
            except json.JSONDecodeError:
                explanation = {"raw": event.llm_explanation}
            return Response({"event_id": pk, "status": "ready", "cached": True, "explanation": explanation})
        if pk in _explaining_pks:
            return Response({"event_id": pk, "status": "pending",
                             "message": "LLM analysis in progress. Poll again in 30s."},
                            status=status.HTTP_202_ACCEPTED)
        _explaining_pks.add(pk)
        threading.Thread(target=_run_background_explain, args=(pk, False),
                         daemon=True, name=f"llm-explain-{pk}").start()
        return Response({"event_id": pk, "status": "pending", "cached": False,
                         "llm_model": "llama3.2:1b (CPU ~30s)",
                         "message": "LLM analysis queued. Poll GET .../explain/ every 30s.",
                         "poll_url": f"/api/events/{pk}/explain/"},
                        status=status.HTTP_202_ACCEPTED)


class CampaignAnalysisView(APIView):
    """GET /api/events/campaign/?limit=10 — campaign-pattern analysis."""

    def get(self, request):
        global _campaign_running
        try:
            limit = min(int(request.query_params.get("limit", 10)), 50)
        except (TypeError, ValueError):
            limit = 10
        events = DetectionEvent.objects.order_by("-timestamp")[:limit]
        threat_list = [_event_to_dict(e) for e in events]
        if not threat_list:
            return Response({"error": "No events found."}, status=status.HTTP_404_NOT_FOUND)
        if _campaign_running:
            return Response({"status": "pending", "message": "Campaign already running."},
                            status=status.HTTP_202_ACCEPTED)
        result_holder: dict = {}
        _campaign_running = True

        def _run():
            global _campaign_running
            result_holder["result"] = explain_campaign(threat_list)
            result_holder["count"]  = len(threat_list)
            _campaign_running = False

        t = threading.Thread(target=_run, daemon=True, name="llm-campaign")
        t.start()
        t.join(timeout=30)
        if "result" in result_holder:
            return Response({"events_analysed": result_holder["count"],
                             "status": "ready", "analysis": result_holder["result"]})
        return Response({"status": "pending", "events_queued": len(threat_list),
                         "message": "Campaign analysis running. Re-request in 1-2 min."},
                        status=status.HTTP_202_ACCEPTED)


class ReExplainView(APIView):
    """POST /api/events/<id>/re-explain/ — force fresh background analysis."""

    def post(self, request, pk: int):
        try:
            DetectionEvent.objects.get(pk=pk)
        except DetectionEvent.DoesNotExist:
            return Response({"error": f"Event {pk} not found."}, status=status.HTTP_404_NOT_FOUND)
        if pk in _explaining_pks:
            return Response({"event_id": pk, "status": "pending",
                             "message": "Re-explanation already in progress."},
                            status=status.HTTP_202_ACCEPTED)
        _explaining_pks.add(pk)
        threading.Thread(target=_run_background_explain, args=(pk, True),
                         daemon=True, name=f"re-explain-{pk}").start()
        return Response({"event_id": pk, "status": "pending",
                         "message": f"Re-explanation queued. Poll GET /api/events/{pk}/explain/"},
                        status=status.HTTP_202_ACCEPTED)


# ──────────────────────────────────────────────────────────────────────
# SOC Dashboard — HTML views
# ──────────────────────────────────────────────────────────────────────

def dashboard_view(request):
    """GET /monitor/ — SOC dashboard main page."""
    events = NetworkEvent.objects.order_by("-timestamp")[:50]

    # Severity counts for stat cards
    severity_counts = dict(
        NetworkEvent.objects.values_list("severity")
        .annotate(c=Count("id"))
        .values_list("severity", "c")
    )

    total_events = NetworkEvent.objects.count()
    active_threats = NetworkEvent.objects.filter(is_active=True).count()
    critical_count = severity_counts.get("Critical", 0)
    high_count     = severity_counts.get("High", 0)

    # Chart data: packet counts for the last 20 active events (oldest→newest for chart)
    chart_events = list(
        NetworkEvent.objects.order_by("-timestamp")[:20]
        .values("timestamp", "packet_count", "attack_type")
    )
    chart_events.reverse()
    chart_labels  = [e["timestamp"].strftime("%H:%M:%S") for e in chart_events]
    chart_data    = [e["packet_count"] for e in chart_events]

    return render(request, "monitor/dashboard.html", {
        "events":        events,
        "total_events":  total_events,
        "active_threats": active_threats,
        "critical_count": critical_count,
        "high_count":    high_count,
        "chart_labels":  json.dumps(chart_labels),
        "chart_data":    json.dumps(chart_data),
    })


def explain_with_ai(request, event_id):
    """
    POST /monitor/explain/<event_id>/  — AJAX endpoint for AI analysis.
    Returns JsonResponse with {success, analysis, cached}.
    """
    if request.method != "POST":
        return JsonResponse({"success": False, "error": "POST required."}, status=405)

    event = get_object_or_404(NetworkEvent, pk=event_id)

    # Return cached result if available
    try:
        existing = event.aianalysis
        return JsonResponse({"success": True, "analysis": existing.analysis_text, "cached": True})
    except AIAnalysis.DoesNotExist:
        pass

    try:
        from .utils.ai_engine import get_analysis
        text = get_analysis(event)
        AIAnalysis.objects.create(event=event, analysis_text=text)
        return JsonResponse({"success": True, "analysis": text, "cached": False})
    except Exception as exc:  # noqa: BLE001
        logger.error("[explain_with_ai] Event #%s: %s", event_id, exc)
        return JsonResponse({"success": False, "error": str(exc)}, status=500)
