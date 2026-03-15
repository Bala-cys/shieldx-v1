"""
ShieldX Monitor Service — Attack Classifier (stateless)
Ported from files/attack_classifier.py — unchanged logic.
"""
import logging
from enum import Enum
from typing import Optional
from .realtime_analyzer import DetectionResult

logger = logging.getLogger(__name__)


class AttackType(str, Enum):
    SYN_FLOOD  = "SYN_FLOOD"
    ICMP_FLOOD = "ICMP_FLOOD"
    UDP_FLOOD  = "UDP_FLOOD"
    UNKNOWN    = "UNKNOWN"
    NONE       = "NONE"


class AttackClassifier:
    _SYN_FLAG = "S"
    _ACK_FLAG = "A"

    def classify(self, result: DetectionResult) -> AttackType:
        if not result.is_suspicious:
            return AttackType.NONE
        attack = self._classify_protocol(result.protocol, result.tcp_flags)
        logger.info("Classification: %s -> %s", result.src_ip, attack.value)
        return attack

    def _classify_protocol(self, protocol: str, tcp_flags: Optional[str]) -> AttackType:
        if protocol == "TCP":
            return self._classify_tcp(tcp_flags)
        if protocol == "ICMP":
            return AttackType.ICMP_FLOOD
        if protocol == "UDP":
            return AttackType.UDP_FLOOD
        return AttackType.UNKNOWN

    def _classify_tcp(self, flags: Optional[str]) -> AttackType:
        if flags is None:
            return AttackType.UNKNOWN
        if self._SYN_FLAG in flags and self._ACK_FLAG not in flags:
            return AttackType.SYN_FLOOD
        return AttackType.UNKNOWN

    @staticmethod
    def describe(attack: AttackType) -> str:
        return {
            AttackType.SYN_FLOOD:  "TCP SYN Flood — exhausts server connection table.",
            AttackType.ICMP_FLOOD: "ICMP Flood — saturates bandwidth with echo requests.",
            AttackType.UDP_FLOOD:  "UDP Flood — overwhelms random ports with UDP datagrams.",
            AttackType.UNKNOWN:    "Unknown attack pattern — suspicious traffic detected.",
            AttackType.NONE:       "No attack detected.",
        }.get(attack, "No description available.")
