"""
ShieldX Monitor — Django-integrated Controller
Replaces: files/main.py ShieldXController

Uses Django ORM for persistence instead of SQLite/JSON files.
"""
import logging
import os
import signal
import sys

from django.utils import timezone

from .services.traffic_monitor import PacketInfo, TrafficMonitor
from .services.realtime_analyzer import RealTimeAnalyzer
from .services.attack_classifier import AttackClassifier, AttackType
from .services.auto_blocker import AutoBlocker
from .services.alert_manager import AlertLevel, AlertManager

logger = logging.getLogger(__name__)


class ShieldXController:
    """
    Central orchestrator — identical pipeline to the original main.py,
    but persistence goes through Django ORM instead of SQLite/JSON files.
    """

    def __init__(self, interface=None, threshold=100, window_seconds=5, auto_blacklist_threshold=3):
        # Lazy import so Django ORM is only used when Django is fully set up
        from .models import DetectionEvent, IPReputation
        self._DetectionEvent  = DetectionEvent
        self._IPReputation    = IPReputation

        self.analyzer   = RealTimeAnalyzer(threshold, window_seconds)
        self.classifier = AttackClassifier()
        self.blocker    = AutoBlocker()
        self.alerts     = AlertManager()
        self.auto_blacklist_threshold = auto_blacklist_threshold

        self.monitor = TrafficMonitor(callback=self._handle_packet, interface=interface)

        logger.info(
            "ShieldX (Django) initialised | interface=%s | threshold=%d/%ds | blacklist_after=%d",
            interface or "all", threshold, window_seconds, auto_blacklist_threshold,
        )

    # ------------------------------------------------------------------
    # Packet pipeline (same logic as original)
    # ------------------------------------------------------------------
    def _handle_packet(self, packet: PacketInfo) -> None:
        try:
            self._pipeline(packet)
        except Exception as exc:
            logger.error("Unhandled error for %s: %s", packet.src_ip, exc, exc_info=True)

    def _pipeline(self, packet: PacketInfo) -> None:
        src_ip = packet.src_ip

        # 1. Whitelist check
        if self._IPReputation.objects.filter(ip=src_ip, status="whitelisted").exists():
            return

        # 2. Already blacklisted → block
        if self._IPReputation.objects.filter(ip=src_ip, status="blacklisted").exists():
            if self.blocker.block(src_ip):
                self._emit_event(src_ip, "REPEAT_OFFENDER", "BLOCKED", AlertLevel.CRITICAL,
                                 packet, "Blocked on sight — previously blacklisted IP.")
            return

        # 3. Rate analysis
        result = self.analyzer.analyze(packet)
        if not result.is_suspicious:
            return

        # 4. Attack classification
        attack = self.classifier.classify(result)

        # 5. Record offense and decide action
        rep, _ = self._IPReputation.objects.get_or_create(ip=src_ip, defaults={"status": "whitelisted"})
        if rep.status == "whitelisted":
            return

        rep.offense_count += 1
        if rep.offense_count >= self.auto_blacklist_threshold:
            rep.status = "blacklisted"
        rep.save()

        if rep.status == "blacklisted":
            try:
                self.blocker.block(src_ip)
            except (PermissionError, RuntimeError) as exc:
                logger.error("Could not block %s: %s", src_ip, exc)
            self._emit_event(
                src_ip, attack.value, "BLOCKED", AlertLevel.CRITICAL, packet,
                f"Auto-blocked after {rep.offense_count} offenses — {self.classifier.describe(attack)}",
                packet_count=result.packet_count,
            )
        else:
            self._emit_event(
                src_ip, attack.value, "FLAGGED", AlertLevel.WARNING, packet,
                f"Suspicious traffic ({rep.offense_count} offenses) — {self.classifier.describe(attack)}",
                packet_count=result.packet_count,
            )

    def _emit_event(self, src_ip, attack_type, action, level, packet, message, packet_count=None):
        self._DetectionEvent.objects.create(
            src_ip=src_ip,
            dst_ip=packet.dst_ip,
            attack_type=attack_type,
            protocol=packet.protocol,
            packet_count=packet_count,
            action_taken=action,
            message=message,
            timestamp=timezone.now(),
        )
        self.alerts.send_alert(
            level=level, src_ip=src_ip, attack_type=attack_type,
            action=action, message=message,
        )

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    def start(self, async_mode: bool = False) -> None:
        self._register_signal_handlers()
        if async_mode:
            self.monitor.start_async()
        else:
            logger.info("ShieldX starting — press Ctrl+C to stop.")
            try:
                self.monitor.start()
            except KeyboardInterrupt:
                self.shutdown()

    def shutdown(self) -> None:
        logger.info("ShieldX shutting down…")
        self.blocker.unblock_all()
        logger.info("ShieldX stopped.")

    def _register_signal_handlers(self) -> None:
        signal.signal(signal.SIGINT,  self._on_signal)
        signal.signal(signal.SIGTERM, self._on_signal)

    def _on_signal(self, signum, frame) -> None:
        logger.info("Signal %d received — shutting down.", signum)
        self.shutdown()
        sys.exit(0)
