"""
ShieldX Monitor Service — Traffic Monitor (Scapy)
Ported from files/traffic_monitor.py — unchanged logic.
"""
import logging
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Optional

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP
except ImportError:
    raise ImportError("Scapy is required: pip install scapy")

logger = logging.getLogger(__name__)


@dataclass
class PacketInfo:
    """Structured representation of a captured network packet."""
    src_ip:    str
    dst_ip:    str
    protocol:  str
    tcp_flags: Optional[str]
    timestamp: datetime = field(default_factory=datetime.utcnow)
    size:      int = 0


def _extract_packet_info(packet) -> Optional[PacketInfo]:
    if not packet.haslayer(IP):
        return None
    ip_layer = packet[IP]
    src_ip, dst_ip, size = ip_layer.src, ip_layer.dst, len(packet)
    if packet.haslayer(TCP):
        tcp_flags, protocol = str(packet[TCP].flags), "TCP"
    elif packet.haslayer(UDP):
        tcp_flags, protocol = None, "UDP"
    elif packet.haslayer(ICMP):
        tcp_flags, protocol = None, "ICMP"
    else:
        tcp_flags, protocol = None, "OTHER"
    return PacketInfo(src_ip=src_ip, dst_ip=dst_ip, protocol=protocol,
                      tcp_flags=tcp_flags, size=size)


class TrafficMonitor:
    def __init__(self, callback: Callable[[PacketInfo], None],
                 interface: Optional[str] = None,
                 packet_filter: str = "ip", count: int = 0):
        self.callback = callback
        self.interface = interface
        self.packet_filter = packet_filter
        self.count = count
        self._running = False

    def _process_raw_packet(self, packet) -> None:
        try:
            info = _extract_packet_info(packet)
            if info:
                self.callback(info)
        except Exception as exc:
            logger.error("Error processing packet: %s", exc, exc_info=True)

    def start(self) -> None:
        logger.info("TrafficMonitor starting on interface=%s", self.interface or "all")
        self._running = True
        try:
            sniff(iface=self.interface, filter=self.packet_filter,
                  prn=self._process_raw_packet, store=False, count=self.count)
        except PermissionError:
            logger.critical("Root/admin privileges required for packet capture.")
            raise
        finally:
            self._running = False

    def start_async(self) -> None:
        import threading
        thread = threading.Thread(target=self.start, daemon=True, name="TrafficMonitor")
        thread.start()
        logger.info("TrafficMonitor running in background thread.")
