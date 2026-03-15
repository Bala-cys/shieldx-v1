"""
Live test of the enhanced ShieldX email alert format.
Simulates a Critical DDoS event and sends the full SOC alert email.
"""
import django, os, sys
sys.path.insert(0, '.')
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'shieldx.settings')
django.setup()

from monitor.models import NetworkEvent
from monitor.utils.email_alerts import send_attack_alert, check_and_alert_repeated
from django.conf import settings

print("="*60)
print("ShieldX Enhanced Email Alert — Live Test")
print(f"Recipient : {settings.ADMIN_EMAIL}")
print("="*60)

# Get a Critical event from DB for the test
event = NetworkEvent.objects.filter(severity__in=["Critical","High"]).first()

if not event:
    print("No Critical/High event found. Creating a test event…")
    from django.utils import timezone
    event = NetworkEvent.objects.create(
        source_ip="185.220.101.47",
        destination_ip="10.0.1.5",
        attack_type="DDoS",
        packet_count=98420,
        severity="Critical",
        is_active=True,
    )

print(f"\nUsing event: [{event.severity}] {event.attack_type} from {event.source_ip}")
print(f"Sending enhanced SOC alert email to {settings.ADMIN_EMAIL}…\n")

# Test single alert
ok = send_attack_alert(event, repeated=False)
print(f"Single alert  : {'✅ SUCCESS' if ok else '❌ FAILED'}")

# Also test repeated-attack alert (forced)
ok2 = send_attack_alert(event, repeated=True)
print(f"Repeated alert: {'✅ SUCCESS' if ok2 else '❌ FAILED'}")

print("\nCheck your inbox at:", settings.ADMIN_EMAIL)
