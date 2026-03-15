"""Seed demo NetworkEvent data. Run from shieldx_django/ folder."""
import django, os
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "shieldx.settings")
django.setup()

from monitor.models import NetworkEvent
from django.utils import timezone

rows = [
    ("185.220.101.47","10.0.1.5",   "DDoS",       98420,"Critical"),
    ("198.51.100.23", "10.0.1.5",   "DDoS",       74100,"Critical"),
    ("167.71.82.44",  "10.0.1.5",   "DDoS",       62100,"Critical"),
    ("103.21.244.9",  "10.0.2.12",  "DoS",        45000,"High"),
    ("104.21.56.88",  "10.0.0.1",   "DoS",        18900,"High"),
    ("185.220.101.50","10.0.0.1",   "DoS",        29800,"High"),
    ("92.118.160.55", "10.0.2.12",  "BruteForce",  3200,"High"),
    ("5.188.86.172",  "10.0.3.1",   "PortScan",     890,"Medium"),
    ("212.129.33.59", "10.0.3.1",   "BruteForce",   550,"Medium"),
    ("176.10.104.240","10.0.3.1",   "PortScan",    1200,"Medium"),
    ("45.76.122.7",   "10.0.0.1",   "PortScan",     320,"Low"),
    ("91.108.56.10",  "10.0.2.12",  "Unknown",      210,"Low"),
]

created = 0
for src, dst, atk, pkt, sev in rows:
    _, made = NetworkEvent.objects.get_or_create(
        source_ip=src, attack_type=atk,
        defaults=dict(
            destination_ip=dst, packet_count=pkt, severity=sev,
            is_active=sev in ("Critical", "High"),
        )
    )
    if made:
        created += 1
        print(f"  + {sev:8} | {atk:11} | {src}")
    else:
        print(f"  ~ exists  | {atk:11} | {src}")

print(f"\nDone. Created={created}  Total={NetworkEvent.objects.count()}")
for sev in ("Critical","High","Medium","Low"):
    print(f"  {sev}: {NetworkEvent.objects.filter(severity=sev).count()}")
