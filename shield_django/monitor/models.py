"""
ShieldX Monitor — Django Models

Existing models: DetectionEvent, IPReputation  (REST API layer)
New models:      NetworkEvent, AIAnalysis       (SOC Dashboard layer)
"""
from django.db import models
from django.utils import timezone


# ──────────────────────────────────────────────────────────────────────
# Existing REST API Models
# ──────────────────────────────────────────────────────────────────────

class DetectionEvent(models.Model):
    """Stores every detection event (flagged or blocked)."""

    ATTACK_CHOICES = [
        ("SYN_FLOOD",       "SYN Flood"),
        ("ICMP_FLOOD",      "ICMP Flood"),
        ("UDP_FLOOD",       "UDP Flood"),
        ("UNKNOWN",         "Unknown"),
        ("REPEAT_OFFENDER", "Repeat Offender"),
        ("NONE",            "None"),
    ]

    ACTION_CHOICES = [
        ("FLAGGED", "Flagged"),
        ("BLOCKED", "Blocked"),
    ]

    src_ip       = models.GenericIPAddressField(db_index=True)
    dst_ip       = models.GenericIPAddressField(null=True, blank=True)
    attack_type  = models.CharField(max_length=32, choices=ATTACK_CHOICES, db_index=True)
    protocol     = models.CharField(max_length=8, blank=True, default="")
    packet_count = models.PositiveIntegerField(null=True, blank=True)
    action_taken = models.CharField(max_length=16, choices=ACTION_CHOICES)
    message      = models.TextField(blank=True, default="")
    timestamp    = models.DateTimeField(default=timezone.now, db_index=True)

    llm_explanation = models.TextField(
        blank=True, null=True,
        help_text="Full JSON explanation returned by the local Ollama model.",
    )
    auto_severity = models.CharField(
        max_length=20, blank=True, default="",
        help_text="AI-assessed severity: CRITICAL, HIGH, MEDIUM, or LOW.",
    )
    mitre_attack = models.CharField(
        max_length=100, blank=True, default="",
        help_text="MITRE ATT&CK technique, e.g. 'T1498 - Network Denial of Service'.",
    )

    class Meta:
        ordering            = ["-timestamp"]
        verbose_name        = "Detection Event"
        verbose_name_plural = "Detection Events"

    def __str__(self):
        return f"[{self.action_taken}] {self.src_ip} — {self.attack_type} @ {self.timestamp:%Y-%m-%d %H:%M:%S}"


class IPReputation(models.Model):
    """Blacklist / whitelist with offense tracking."""

    STATUS_CHOICES = [
        ("blacklisted", "Blacklisted"),
        ("whitelisted", "Whitelisted"),
    ]

    ip            = models.GenericIPAddressField(unique=True, db_index=True)
    status        = models.CharField(max_length=16, choices=STATUS_CHOICES)
    offense_count = models.PositiveIntegerField(default=0)
    notes         = models.CharField(max_length=255, blank=True, default="")
    added_at      = models.DateTimeField(default=timezone.now)
    updated_at    = models.DateTimeField(auto_now=True)

    class Meta:
        ordering            = ["-added_at"]
        verbose_name        = "IP Reputation"
        verbose_name_plural = "IP Reputations"

    def __str__(self):
        return f"{self.ip} [{self.status.upper()}] (offenses: {self.offense_count})"

    @property
    def is_blacklisted(self):
        return self.status == "blacklisted"

    @property
    def is_whitelisted(self):
        return self.status == "whitelisted"


# ──────────────────────────────────────────────────────────────────────
# SOC Dashboard Models
# ──────────────────────────────────────────────────────────────────────

class NetworkEvent(models.Model):
    """SOC dashboard model — structured event with severity classification."""

    ATTACK_CHOICES = [
        ("DoS",        "Denial of Service"),
        ("DDoS",       "Distributed DoS"),
        ("PortScan",   "Port Scan"),
        ("BruteForce", "Brute Force"),
        ("Unknown",    "Unknown"),
    ]

    SEVERITY_CHOICES = [
        ("Low",      "Low"),
        ("Medium",   "Medium"),
        ("High",     "High"),
        ("Critical", "Critical"),
    ]

    source_ip      = models.GenericIPAddressField(db_index=True)
    destination_ip = models.GenericIPAddressField()
    attack_type    = models.CharField(max_length=20, choices=ATTACK_CHOICES, db_index=True)
    packet_count   = models.IntegerField(default=0)
    severity       = models.CharField(max_length=10, choices=SEVERITY_CHOICES, db_index=True)
    timestamp      = models.DateTimeField(auto_now_add=True, db_index=True)
    is_active      = models.BooleanField(default=True, db_index=True)

    class Meta:
        ordering            = ["-timestamp"]
        verbose_name        = "Network Event"
        verbose_name_plural = "Network Events"

    def __str__(self):
        return f"[{self.severity}] {self.attack_type} from {self.source_ip} @ {self.timestamp:%H:%M:%S}"

    @property
    def severity_color(self):
        return {
            "Low":      "#28a745",
            "Medium":   "#ffc107",
            "High":     "#fd7e14",
            "Critical": "#ff2b2b",
        }.get(self.severity, "#aaaaaa")

    @property
    def has_ai_analysis(self):
        return hasattr(self, "aianalysis")


class AIAnalysis(models.Model):
    """Cached AI-generated analysis for a NetworkEvent."""

    event          = models.OneToOneField(
        NetworkEvent, on_delete=models.CASCADE, related_name="aianalysis"
    )
    analysis_text  = models.TextField()
    generated_at   = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name        = "AI Analysis"
        verbose_name_plural = "AI Analyses"

    def __str__(self):
        return f"AI Analysis for Event #{self.event_id} ({self.generated_at:%Y-%m-%d %H:%M})"
