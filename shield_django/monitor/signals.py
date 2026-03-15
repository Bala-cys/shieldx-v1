"""
monitor/signals.py
Django signals for automatic email alerts and LLM auto-explain.
"""
import logging
import threading

from django.db.models.signals import post_save
from django.dispatch import receiver

from .models import DetectionEvent, NetworkEvent
from .llm_explainer import explain_threat, _is_error_response

logger = logging.getLogger(__name__)

# ──────────────────────────────────────────────────────────────────────
# DetectionEvent — Auto LLM explanation on creation
# ──────────────────────────────────────────────────────────────────────

def _auto_explain_worker(pk: int) -> None:
    """Background thread: call Ollama and save the result."""
    import json
    try:
        event = DetectionEvent.objects.get(pk=pk)
    except DetectionEvent.DoesNotExist:
        return

    event_dict = {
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

    explanation = explain_threat(event_dict)

    if _is_error_response(explanation):
        logger.warning("[Signal] LLM error for DetectionEvent #%s — not caching", pk)
        return

    mitre_id   = explanation.get("mitre_attack_id", "")
    mitre_name = explanation.get("mitre_attack_name", "")
    mitre      = f"{mitre_id} - {mitre_name}".strip(" -") if (mitre_id or mitre_name) else ""

    DetectionEvent.objects.filter(pk=pk).update(
        llm_explanation=json.dumps(explanation, ensure_ascii=False),
        auto_severity=explanation.get("severity", ""),
        mitre_attack=mitre,
    )
    logger.info("[Signal] Saved LLM explanation for DetectionEvent #%s", pk)


@receiver(post_save, sender=DetectionEvent)
def auto_explain_threat(sender, instance, created, **kwargs):
    """Auto-trigger LLM explanation in background when a new event is created."""
    if created and not instance.llm_explanation:
        threading.Thread(
            target=_auto_explain_worker,
            args=(instance.pk,),
            daemon=True,
            name=f"auto-explain-{instance.pk}",
        ).start()
        logger.info("[Signal] Queued auto-explain for DetectionEvent #%s", instance.pk)


# ──────────────────────────────────────────────────────────────────────
# NetworkEvent — Email alert on creation for High/Critical events
# ──────────────────────────────────────────────────────────────────────

def _send_alert_worker(pk: int) -> None:
    """Background thread: send email alert with repeated-attack detection."""
    try:
        from .models import NetworkEvent
        from .utils.email_alerts import check_and_alert_repeated
        event = NetworkEvent.objects.get(pk=pk)
        check_and_alert_repeated(event)
    except Exception as exc:  # noqa: BLE001
        logger.error("[Signal] Email alert failed for NetworkEvent #%s: %s", pk, exc)


@receiver(post_save, sender=NetworkEvent)
def network_event_alert(sender, instance, created, **kwargs):
    """Send email alert when a High or Critical NetworkEvent is created."""
    if created and instance.severity in ("High", "Critical"):
        threading.Thread(
            target=_send_alert_worker,
            args=(instance.pk,),
            daemon=True,
            name=f"alert-email-{instance.pk}",
        ).start()
        logger.info("[Signal] Queued email alert for NetworkEvent #%s (severity=%s)",
                    instance.pk, instance.severity)
