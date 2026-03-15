"""
ShieldX Monitor Service — Alert Manager
Extended from files/alert_manager.py with a DjangoEmailAlertHandler.
"""
import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import List, Optional

logger = logging.getLogger(__name__)


class AlertLevel(str, Enum):
    INFO     = "INFO"
    WARNING  = "WARNING"
    CRITICAL = "CRITICAL"


_LEVEL_COLORS = {
    AlertLevel.INFO:     "\033[94m",
    AlertLevel.WARNING:  "\033[93m",
    AlertLevel.CRITICAL: "\033[91m",
}
_RESET = "\033[0m"


@dataclass
class Alert:
    level:       AlertLevel
    src_ip:      str
    attack_type: str
    action:      str
    message:     str
    timestamp:   datetime = None

    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.utcnow()

    def formatted_timestamp(self) -> str:
        return self.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")


class AlertHandler(ABC):
    @abstractmethod
    def handle(self, alert: Alert) -> None: ...


class ConsoleAlertHandler(AlertHandler):
    WIDTH = 57

    def handle(self, alert: Alert) -> None:
        color  = _LEVEL_COLORS.get(alert.level, "")
        border = "─" * self.WIDTH
        lines = [
            f"┌{border}┐",
            f"│ {color}[{alert.level.value}]{_RESET} {alert.formatted_timestamp():<{self.WIDTH - len(alert.level.value) - 3}}│",
            f"│ {'Source IP':<12}: {alert.src_ip:<{self.WIDTH - 16}}│",
            f"│ {'Attack Type':<12}: {alert.attack_type:<{self.WIDTH - 16}}│",
            f"│ {'Action':<12}: {alert.action:<{self.WIDTH - 16}}│",
            f"│ {'Message':<12}: {alert.message:<{self.WIDTH - 16}}│",
            f"└{border}┘",
        ]
        print("\n".join(lines))


class LoggingAlertHandler(AlertHandler):
    _LOG_LEVELS = {
        AlertLevel.INFO:     logging.INFO,
        AlertLevel.WARNING:  logging.WARNING,
        AlertLevel.CRITICAL: logging.CRITICAL,
    }

    def handle(self, alert: Alert) -> None:
        level = self._LOG_LEVELS.get(alert.level, logging.INFO)
        logging.log(level, "[%s] src=%s type=%s action=%s msg=%s",
                    alert.level.value, alert.src_ip, alert.attack_type,
                    alert.action, alert.message)


class DjangoEmailAlertHandler(AlertHandler):
    """
    Sends email alerts via Django's email backend.
    Only sends for CRITICAL alerts to avoid spam.
    """

    def __init__(self, recipient_list: List[str], min_level: AlertLevel = AlertLevel.CRITICAL):
        self.recipient_list = recipient_list
        self.min_level = min_level

    def handle(self, alert: Alert) -> None:
        level_order = [AlertLevel.INFO, AlertLevel.WARNING, AlertLevel.CRITICAL]
        if level_order.index(alert.level) < level_order.index(self.min_level):
            return
        try:
            from django.core.mail import send_mail
            from django.conf import settings
            subject = f"[ShieldX {alert.level.value}] {alert.attack_type} from {alert.src_ip}"
            body = (
                f"ShieldX Alert\n"
                f"{'='*50}\n"
                f"Level:       {alert.level.value}\n"
                f"Timestamp:   {alert.formatted_timestamp()}\n"
                f"Source IP:   {alert.src_ip}\n"
                f"Attack Type: {alert.attack_type}\n"
                f"Action:      {alert.action}\n"
                f"Message:     {alert.message}\n"
                f"{'='*50}\n"
            )
            send_mail(
                subject=subject,
                message=body,
                from_email=settings.DEFAULT_FROM_EMAIL,
                recipient_list=self.recipient_list,
                fail_silently=True,
            )
            logger.info("Email alert sent to %s", self.recipient_list)
        except Exception as exc:
            logger.error("DjangoEmailAlertHandler failed: %s", exc)


class AlertManager:
    def __init__(self, handlers: Optional[List[AlertHandler]] = None) -> None:
        self._handlers: List[AlertHandler] = handlers or []
        if not self._handlers:
            self._handlers.append(ConsoleAlertHandler())
            self._handlers.append(LoggingAlertHandler())

    def register_handler(self, handler: AlertHandler) -> None:
        self._handlers.append(handler)
        logger.info("AlertHandler registered: %s", type(handler).__name__)

    def send_alert(self, level: AlertLevel, src_ip: str, attack_type: str,
                   action: str, message: str, timestamp: Optional[datetime] = None) -> None:
        alert = Alert(level=level, src_ip=src_ip, attack_type=attack_type,
                      action=action, message=message, timestamp=timestamp)
        for handler in self._handlers:
            try:
                handler.handle(alert)
            except Exception as exc:
                logger.error("AlertHandler %s raised: %s", type(handler).__name__, exc, exc_info=True)
