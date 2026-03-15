"""
monitor/utils/email_alerts.py

Professional SOC-style HTML email alerts for ShieldX.
Sends detailed threat reports for High/Critical NetworkEvents,
and repeated-attack summaries when the same attack fires multiple times.
"""
import logging
from datetime import datetime

from django.conf import settings
from django.core.mail import send_mail

logger = logging.getLogger(__name__)

# ──────────────────────────────────────────────────────────────────────
# Per-attack-type knowledge base
# ──────────────────────────────────────────────────────────────────────

_ATTACK_KB = {
    "DDoS": {
        "full_name": "Distributed Denial of Service (DDoS)",
        "overview": (
            "A DDoS attack floods a target server or network with massive amounts of traffic "
            "originating from many different compromised machines (botnets) simultaneously. "
            "The goal is to exhaust server resources — CPU, memory, and bandwidth — making "
            "legitimate users unable to access the service."
        ),
        "impact": (
            "Complete service outage for all legitimate users, significant financial loss due "
            "to downtime, reputational damage, potential cascade failure of dependent services, "
            "and increased infrastructure costs from emergency scaling."
        ),
        "mitre": "T1498 - Network Denial of Service",
        "actions": [
            "Block the attacking IP range at the perimeter firewall immediately.",
            "Enable DDoS protection / scrubbing service (Cloudflare, AWS Shield, etc.).",
            "Apply rate limiting and connection throttling on the affected server.",
            "Activate upstream ISP-level null routing for the attacking IP range.",
            "Monitor traffic patterns for new attack vectors from other source IPs.",
            "Preserve packet capture logs for forensic analysis.",
        ],
    },
    "DoS": {
        "full_name": "Denial of Service (DoS)",
        "overview": (
            "A DoS attack sends a high volume of malicious packets or requests from a single "
            "source to overwhelm a target system. Unlike DDoS, this originates from one machine. "
            "Common variants include SYN Flood, UDP Flood, HTTP Flood, and ICMP Flood, each "
            "exploiting different protocol weaknesses to exhaust server resources."
        ),
        "impact": (
            "Service unavailability for legitimate users, CPU and memory exhaustion on the "
            "target server, potential kernel-level instability, and degraded performance across "
            "interconnected systems sharing the same infrastructure."
        ),
        "mitre": "T1498.001 - Direct Network Flood",
        "actions": [
            "Block the source IP at the firewall and edge router immediately.",
            "Apply SYN cookie protection to handle TCP SYN flood variants.",
            "Enable rate limiting on the affected port and protocol.",
            "Contact your ISP for upstream filtering if the attack saturates your link.",
            "Monitor for escalation into a DDoS from additional IPs.",
            "Review and tighten firewall rules for unused ports.",
        ],
    },
    "BruteForce": {
        "full_name": "Brute Force / Credential Stuffing Attack",
        "overview": (
            "A Brute Force attack systematically tries large numbers of username/password "
            "combinations to gain unauthorized access to a system. Modern variants use "
            "credential stuffing (leaked credential lists), password spraying (common passwords "
            "across many accounts), or dictionary attacks targeting authentication endpoints."
        ),
        "impact": (
            "Unauthorized access to user accounts, privilege escalation if an admin account is "
            "compromised, data exfiltration, ransomware deployment, lateral movement within the "
            "network, and regulatory/compliance violations from unauthorized data access."
        ),
        "mitre": "T1110 - Brute Force",
        "actions": [
            "Immediately block the attacking IP at the firewall.",
            "Lock out or temporarily suspend accounts targeted by the attack.",
            "Enable multi-factor authentication (MFA) on all exposed services.",
            "Implement account lockout after 5 failed login attempts.",
            "Review authentication logs for any successful logins from the attacker.",
            "Deploy a Web Application Firewall (WAF) with bot detection if not present.",
        ],
    },
    "PortScan": {
        "full_name": "Port Scan / Network Reconnaissance",
        "overview": (
            "Port scanning is a reconnaissance technique where an attacker probes a target "
            "system's TCP/UDP ports to identify open services, operating system fingerprint, "
            "and potential vulnerabilities. Tools like Nmap, Masscan, and Zmap are commonly "
            "used. This usually precedes a targeted exploitation attempt."
        ),
        "impact": (
            "While passive in itself, successful reconnaissance gives attackers a blueprint "
            "of your attack surface — identifying vulnerable or misconfigured services, "
            "unpatched software versions, and exposed management interfaces that can be "
            "exploited in follow-up attacks."
        ),
        "mitre": "T1046 - Network Service Discovery",
        "actions": [
            "Block the scanning IP at the perimeter firewall.",
            "Close all non-essential open ports — only expose what is needed.",
            "Enable port scan detection rules in your IDS/IPS (Snort/Suricata).",
            "Audit current firewall rules and remove any stale allowances.",
            "Monitor this IP for follow-up exploitation attempts in the next 24 hours.",
            "Consider deploying a honeypot to gather attacker intelligence.",
        ],
    },
    "Unknown": {
        "full_name": "Unknown / Unclassified Network Event",
        "overview": (
            "An unclassified network event has been detected. The traffic pattern does not "
            "match known attack signatures but exhibits anomalous characteristics compared "
            "to baseline network behaviour. This may indicate a novel attack technique, "
            "obfuscated malware communication, or misclassified legitimate traffic."
        ),
        "impact": (
            "Without classification, the potential impact is uncertain. Unknown events can "
            "range from benign misconfigurations to zero-day exploits, advanced persistent "
            "threats (APT) performing slow reconnaissance, or encrypted command-and-control "
            "traffic from malware already present in the network."
        ),
        "mitre": "T1071 - Application Layer Protocol",
        "actions": [
            "Investigate the source IP in threat intelligence feeds (VirusTotal, Shodan).",
            "Capture and analyse the raw packet payload using Wireshark.",
            "Temporarily block the source IP pending investigation.",
            "Check for any related anomalies in server logs around the same timestamp.",
            "Escalate to Tier-2 SOC analyst for manual review.",
        ],
    },
}

_DEFAULT_KB = _ATTACK_KB["Unknown"]


# ──────────────────────────────────────────────────────────────────────
# Main alert function — NetworkEvent
# ──────────────────────────────────────────────────────────────────────

def send_attack_alert(event, repeated: bool = False) -> bool:
    """
    Send a professional SOC-style HTML email alert for a NetworkEvent.

    Args:
        event:    NetworkEvent instance.
        repeated: True if this is a repeated-attack summary alert.

    Returns:
        True on success, False on failure.
    """
    admin_email = getattr(settings, "ADMIN_EMAIL", "") or getattr(settings, "EMAIL_HOST_USER", "")
    if not admin_email:
        logger.warning("[Email] ADMIN_EMAIL not configured — skipping alert.")
        return False

    kb = _ATTACK_KB.get(event.attack_type, _DEFAULT_KB)

    # ── Subject ────────────────────────────────────────────────────────
    prefix = "⚠️ REPEATED ATTACK DETECTED" if repeated else "🚨 Critical Attack Detected"
    subject = f"ShieldX Security Alert – {prefix} | {kb['full_name']}"

    # ── Severity badge colors ──────────────────────────────────────────
    sev_colors = {
        "Low":      ("#28a745", "#d4edda"),
        "Medium":   ("#856404", "#fff3cd"),
        "High":     ("#9c4a00", "#ffe5cc"),
        "Critical": ("#842029", "#f8d7da"),
    }
    sev_fg, sev_bg = sev_colors.get(event.severity, ("#555", "#eee"))

    # ── Actions list HTML ──────────────────────────────────────────────
    actions_html = "".join(
        f'<li style="padding:5px 0; border-bottom:1px solid #2a2a2a;">'
        f'<span style="color:#ff2b2b; margin-right:8px;">▶</span>{action}</li>'
        for action in kb["actions"]
    )

    # ── Timestamp ──────────────────────────────────────────────────────
    ts = event.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC") if event.timestamp else "N/A"

    # ── Full HTML body ─────────────────────────────────────────────────
    html_body = f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>ShieldX Security Alert</title></head>
<body style="margin:0;padding:20px;background:#0d0d0d;font-family:'Segoe UI',Arial,sans-serif;color:#e0e0e0;">
<div style="max-width:640px;margin:0 auto;background:#141414;border-radius:10px;overflow:hidden;border:1px solid #2a2a2a;">

  <!-- Header -->
  <div style="background:#0a0a0a;padding:24px 28px;border-bottom:2px solid #ff2b2b;">
    <div style="display:flex;align-items:center;gap:12px;">
      <span style="font-size:28px;">🛡</span>
      <div>
        <div style="font-size:22px;font-weight:700;letter-spacing:3px;color:#ff2b2b;">SHIELDX</div>
        <div style="font-size:12px;color:#888;letter-spacing:1px;margin-top:2px;">SECURITY OPERATIONS CENTER</div>
      </div>
    </div>
    <div style="margin-top:16px;padding:12px 16px;background:rgba(255,43,43,0.1);border-left:4px solid #ff2b2b;border-radius:4px;">
      <div style="font-size:15px;font-weight:600;color:#ff6b6b;">
        {"⚠️ REPEATED CRITICAL ATTACK ALERT" if repeated else "🚨 CRITICAL SECURITY ALERT"}
      </div>
      <div style="font-size:13px;color:#aaa;margin-top:4px;">
        {"ShieldX has detected the same attack type multiple times in a short window." if repeated else "ShieldX has detected a critical network attack that requires immediate action."}
      </div>
    </div>
  </div>

  <!-- Attack Details -->
  <div style="padding:24px 28px;">
    <div style="font-size:13px;font-weight:600;text-transform:uppercase;letter-spacing:1px;color:#888;margin-bottom:12px;">
      📋 Attack Details
    </div>
    <table style="width:100%;border-collapse:collapse;">
      <tr>
        <td style="padding:10px 12px;background:#1a1a1a;color:#888;font-size:12px;text-transform:uppercase;letter-spacing:1px;width:160px;border-bottom:1px solid #222;">Attack Type</td>
        <td style="padding:10px 12px;background:#1a1a1a;font-weight:600;border-bottom:1px solid #222;">{kb['full_name']}</td>
      </tr>
      <tr>
        <td style="padding:10px 12px;background:#181818;color:#888;font-size:12px;text-transform:uppercase;letter-spacing:1px;border-bottom:1px solid #222;">Source IP</td>
        <td style="padding:10px 12px;background:#181818;font-family:monospace;color:#58a6ff;border-bottom:1px solid #222;">{event.source_ip}</td>
      </tr>
      <tr>
        <td style="padding:10px 12px;background:#1a1a1a;color:#888;font-size:12px;text-transform:uppercase;letter-spacing:1px;border-bottom:1px solid #222;">Destination IP</td>
        <td style="padding:10px 12px;background:#1a1a1a;font-family:monospace;color:#f8a700;border-bottom:1px solid #222;">{event.destination_ip}</td>
      </tr>
      <tr>
        <td style="padding:10px 12px;background:#181818;color:#888;font-size:12px;text-transform:uppercase;letter-spacing:1px;border-bottom:1px solid #222;">Packet Count</td>
        <td style="padding:10px 12px;background:#181818;border-bottom:1px solid #222;">{event.packet_count:,}</td>
      </tr>
      <tr>
        <td style="padding:10px 12px;background:#1a1a1a;color:#888;font-size:12px;text-transform:uppercase;letter-spacing:1px;border-bottom:1px solid #222;">Detection Time</td>
        <td style="padding:10px 12px;background:#1a1a1a;border-bottom:1px solid #222;">{ts}</td>
      </tr>
      <tr>
        <td style="padding:10px 12px;background:#181818;color:#888;font-size:12px;text-transform:uppercase;letter-spacing:1px;border-bottom:1px solid #222;">MITRE ATT&CK</td>
        <td style="padding:10px 12px;background:#181818;color:#8b949e;font-size:12px;border-bottom:1px solid #222;">{kb['mitre']}</td>
      </tr>
      <tr>
        <td style="padding:10px 12px;background:#1a1a1a;color:#888;font-size:12px;text-transform:uppercase;letter-spacing:1px;">Severity</td>
        <td style="padding:10px 12px;background:#1a1a1a;">
          <span style="background:{sev_bg};color:{sev_fg};padding:4px 12px;border-radius:20px;font-size:12px;font-weight:700;text-transform:uppercase;">
            {event.severity}
          </span>
        </td>
      </tr>
    </table>
  </div>

  <!-- Attack Overview -->
  <div style="padding:0 28px 20px;">
    <div style="background:#0d1117;border:1px solid #21262d;border-left:3px solid #58a6ff;border-radius:6px;padding:18px;">
      <div style="font-size:13px;font-weight:600;text-transform:uppercase;letter-spacing:1px;color:#58a6ff;margin-bottom:10px;">
        📖 Attack Overview
      </div>
      <div style="font-size:14px;line-height:1.7;color:#c9d1d9;">{kb['overview']}</div>
    </div>
  </div>

  <!-- Potential Impact -->
  <div style="padding:0 28px 20px;">
    <div style="background:#1a0a0a;border:1px solid #3a1a1a;border-left:3px solid #ff6b6b;border-radius:6px;padding:18px;">
      <div style="font-size:13px;font-weight:600;text-transform:uppercase;letter-spacing:1px;color:#ff6b6b;margin-bottom:10px;">
        ⚡ Potential Impact
      </div>
      <div style="font-size:14px;line-height:1.7;color:#c9d1d9;">{kb['impact']}</div>
    </div>
  </div>

  <!-- Recommended Actions -->
  <div style="padding:0 28px 24px;">
    <div style="background:#0a1a0a;border:1px solid #1a3a1a;border-left:3px solid #28a745;border-radius:6px;padding:18px;">
      <div style="font-size:13px;font-weight:600;text-transform:uppercase;letter-spacing:1px;color:#28a745;margin-bottom:12px;">
        🛡 Recommended Actions
      </div>
      <ol style="margin:0;padding-left:20px;color:#c9d1d9;">
        {actions_html}
      </ol>
    </div>
  </div>

  <!-- CTA Button -->
  <div style="padding:0 28px 24px;text-align:center;">
    <a href="http://127.0.0.1:8000/monitor/" style="display:inline-block;background:#ff2b2b;color:#fff;padding:12px 32px;border-radius:6px;text-decoration:none;font-weight:600;font-size:14px;letter-spacing:0.5px;">
      🔍 Open SOC Dashboard
    </a>
  </div>

  <!-- Footer -->
  <div style="padding:16px 28px;background:#0a0a0a;border-top:1px solid #2a2a2a;text-align:center;font-size:11px;color:#444;">
    This is an automated alert from <strong style="color:#888;">ShieldX SOC v2.0</strong>.
    Do not reply to this email. &nbsp;|&nbsp; Severity: <strong style="color:{sev_fg};">{event.severity}</strong>
  </div>

</div>
</body>
</html>"""

    # ── Plain-text fallback ────────────────────────────────────────────
    plain = f"""ShieldX Security Monitoring Alert
{"="*50}
{"REPEATED ATTACK DETECTED" if repeated else "CRITICAL ATTACK DETECTED"}

Attack Details:
  Attack Type    : {kb['full_name']}
  Source IP      : {event.source_ip}
  Destination IP : {event.destination_ip}
  Packet Count   : {event.packet_count:,}
  Detection Time : {ts}
  MITRE ATT&CK   : {kb['mitre']}
  Severity       : {event.severity}

Attack Overview:
{kb['overview']}

Potential Impact:
{kb['impact']}

Recommended Actions:
""" + "\n".join(f"  {i+1}. {a}" for i, a in enumerate(kb["actions"])) + f"""

Open SOC Dashboard: http://127.0.0.1:8000/monitor/
{"="*50}
ShieldX SOC v2.0 — Automated Alert
"""

    try:
        send_mail(
            subject=subject,
            message=plain,
            from_email=settings.DEFAULT_FROM_EMAIL,
            recipient_list=[admin_email],
            html_message=html_body,
            fail_silently=False,
        )
        logger.info("[Email] Alert sent for event #%s (%s) to %s", event.pk, event.attack_type, admin_email)
        return True
    except Exception as exc:  # noqa: BLE001
        logger.error("[Email] Failed for event #%s: %s", event.pk, exc)
        return False


# ──────────────────────────────────────────────────────────────────────
# Repeated-attack detection helper
# ──────────────────────────────────────────────────────────────────────

def check_and_alert_repeated(event) -> bool:
    """
    Check if the same attack type from the same source has been seen
    multiple times within the last 10 minutes. If yes, send a REPEATED
    ATTACK alert instead of the standard alert.

    Returns True if a repeated-attack alert was sent.
    """
    from django.utils import timezone
    from datetime import timedelta
    from monitor.models import NetworkEvent

    window = timezone.now() - timedelta(minutes=10)
    count = NetworkEvent.objects.filter(
        source_ip=event.source_ip,
        attack_type=event.attack_type,
        timestamp__gte=window,
    ).count()

    if count >= 3:
        logger.warning(
            "[Email] Repeated attack detected: %s from %s (%d times in 10 min)",
            event.attack_type, event.source_ip, count,
        )
        return send_attack_alert(event, repeated=True)
    else:
        return send_attack_alert(event, repeated=False)
