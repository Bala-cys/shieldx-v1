"""
ShieldX Monitor Service — Real-Time Analyzer (sliding window)
Ported from files/realtime_analyzer.py — unchanged logic.
"""
import logging
import threading
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Optional

from .traffic_monitor import PacketInfo

logger = logging.getLogger(__name__)


@dataclass
class DetectionResult:
    src_ip:         str
    is_suspicious:  bool
    packet_count:   int
    window_seconds: int
    threshold:      int
    protocol:       str
    tcp_flags:      Optional[str]
    timestamp:      datetime


class RealTimeAnalyzer:
    def __init__(self, threshold: int = 100, window_seconds: int = 5):
        if threshold <= 0 or window_seconds <= 0:
            raise ValueError("threshold and window_seconds must be positive integers.")
        self.threshold      = threshold
        self.window_seconds = window_seconds
        self._ip_windows: dict[str, deque] = defaultdict(deque)
        self._lock = threading.RLock()

    def analyze(self, packet: PacketInfo) -> DetectionResult:
        now    = packet.timestamp
        cutoff = now - timedelta(seconds=self.window_seconds)
        src_ip = packet.src_ip
        with self._lock:
            window = self._ip_windows[src_ip]
            while window and window[0] < cutoff:
                window.popleft()
            window.append(now)
            count = len(window)
        is_suspicious = count >= self.threshold
        if is_suspicious:
            logger.warning("Suspicious: %s sent %d pkts in %ds", src_ip, count, self.window_seconds)
        return DetectionResult(src_ip=src_ip, is_suspicious=is_suspicious, packet_count=count,
                               window_seconds=self.window_seconds, threshold=self.threshold,
                               protocol=packet.protocol, tcp_flags=packet.tcp_flags, timestamp=now)

    def reset_ip(self, src_ip: str) -> None:
        with self._lock:
            self._ip_windows.pop(src_ip, None)

    def update_config(self, threshold: int = None, window_seconds: int = None) -> None:
        with self._lock:
            if threshold is not None:
                self.threshold = threshold
            if window_seconds is not None:
                self.window_seconds = window_seconds
