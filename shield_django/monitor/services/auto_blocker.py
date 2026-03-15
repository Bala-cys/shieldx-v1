"""
ShieldX Monitor Service — Auto Blocker (iptables)
Ported from files/auto_blocker.py — unchanged logic.
"""
import ipaddress
import logging
import subprocess
from typing import Set

logger = logging.getLogger(__name__)


def _validate_ip(ip: str) -> str:
    try:
        return str(ipaddress.ip_address(ip))
    except ValueError:
        raise ValueError(f"Invalid IP address: {ip!r}")


def _run_iptables(args: list) -> subprocess.CompletedProcess:
    cmd = ["iptables"] + args
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    except FileNotFoundError:
        raise RuntimeError("iptables not found. Is this a Linux system?")
    except PermissionError:
        raise PermissionError("Root privileges required to run iptables.")
    if result.returncode != 0:
        raise RuntimeError(f"iptables error (rc={result.returncode}): {result.stderr.strip()}")
    return result


class AutoBlocker:
    CHAIN = "INPUT"

    def __init__(self) -> None:
        self._blocked_ips: Set[str] = set()

    def block(self, ip: str) -> bool:
        ip = _validate_ip(ip)
        if ip in self._blocked_ips:
            return False
        _run_iptables(["-I", self.CHAIN, "-s", ip, "-j", "DROP"])
        self._blocked_ips.add(ip)
        logger.warning("BLOCKED: %s", ip)
        return True

    def unblock(self, ip: str) -> bool:
        ip = _validate_ip(ip)
        if ip not in self._blocked_ips:
            return False
        try:
            _run_iptables(["-D", self.CHAIN, "-s", ip, "-j", "DROP"])
        except RuntimeError as exc:
            logger.error("iptables unblock error for %s: %s", ip, exc)
        self._blocked_ips.discard(ip)
        logger.info("UNBLOCKED: %s", ip)
        return True

    def is_blocked(self, ip: str) -> bool:
        return _validate_ip(ip) in self._blocked_ips

    def get_blocked_ips(self) -> Set[str]:
        return set(self._blocked_ips)

    def unblock_all(self) -> int:
        count = sum(1 for ip in list(self._blocked_ips) if self.unblock(ip))
        logger.info("Unblocked all IPs (%d rules removed).", count)
        return count
