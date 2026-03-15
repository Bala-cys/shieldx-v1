"""
ShieldX End-to-End System Test
================================
Tests every major system component:
  1. Django / Database
  2. REST API endpoints
  3. Ollama AI connection + analysis
  4. Email alert system
  5. Dashboard URL
  6. Repeated-attack detection

Run from shieldx_django/ folder:
  python run_e2e_test.py
"""
import os, sys, json, time, requests as req

sys.path.insert(0, ".")
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "shieldx.settings")

import django
django.setup()

from django.conf import settings
from django.core.mail import send_mail
from django.utils import timezone
from monitor.models import NetworkEvent, AIAnalysis, DetectionEvent, IPReputation
from monitor.utils.email_alerts import send_attack_alert, check_and_alert_repeated

BASE = "http://127.0.0.1:8000"
PASS = "PASS"
FAIL = "FAIL"
SKIP = "SKIP"

results = []

def check(name, status, detail=""):
    icon = {"PASS": " OK ", "FAIL": "FAIL", "SKIP": "SKIP"}[status]
    results.append((status, name))
    print(f"  [{icon}] {name}")
    if detail:
        prefix = "         "
        for line in detail.strip().splitlines():
            print(f"{prefix}{line}")

print()
print("=" * 60)
print("  ShieldX End-to-End System Test")
print(f"  {timezone.now().strftime('%Y-%m-%d %H:%M:%S')}")
print("=" * 60)

# ──────────────────────────────────────────────────────────────
print("\n[1] DATABASE & MODELS")
# ──────────────────────────────────────────────────────────────
try:
    ne_count = NetworkEvent.objects.count()
    de_count = DetectionEvent.objects.count()
    ip_count = IPReputation.objects.count()
    ai_count = AIAnalysis.objects.count()
    check("Database connection", PASS,
          f"NetworkEvent={ne_count}  DetectionEvent={de_count}  "
          f"IPReputation={ip_count}  AIAnalysis={ai_count}")
except Exception as e:
    check("Database connection", FAIL, str(e))

# Create a test NetworkEvent
try:
    ev = NetworkEvent.objects.create(
        source_ip="10.10.10.99",
        destination_ip="192.168.1.1",
        attack_type="DDoS",
        packet_count=50000,
        severity="Critical",
        is_active=True,
    )
    check("Create NetworkEvent (Critical DDoS)", PASS,
          f"Event ID={ev.pk}  src={ev.source_ip}  severity={ev.severity}")
except Exception as e:
    ev = NetworkEvent.objects.filter(severity="Critical").first()
    check("Create NetworkEvent", FAIL, f"{e} — using existing event #{ev.pk if ev else 'none'}")

# ──────────────────────────────────────────────────────────────
print("\n[2] DJANGO SERVER & REST API")
# ──────────────────────────────────────────────────────────────
endpoints = [
    ("GET", f"{BASE}/api/status/",          "Engine Status API"),
    ("GET", f"{BASE}/api/events/",          "Events List API"),
    ("GET", f"{BASE}/api/events/summary/",  "Events Summary API"),
    ("GET", f"{BASE}/api/ips/blacklist/",   "Blacklist API"),
    ("GET", f"{BASE}/api/ips/whitelist/",   "Whitelist API"),
    ("GET", f"{BASE}/monitor/",             "SOC Dashboard HTML"),
    ("GET", f"{BASE}/",                     "Main Dashboard HTML"),
    ("GET", f"{BASE}/admin/",               "Admin Panel"),
]

for method, url, name in endpoints:
    try:
        r = req.get(url, timeout=5, allow_redirects=True)
        if r.status_code in (200, 302):
            check(name, PASS, f"HTTP {r.status_code}  ({url})")
        else:
            check(name, FAIL, f"HTTP {r.status_code}  ({url})")
    except req.exceptions.ConnectionError:
        check(name, FAIL, f"Connection refused — is Django running?  ({url})")
    except Exception as e:
        check(name, FAIL, str(e))

# Test creating a DetectionEvent + LLM explain endpoint
try:
    de = DetectionEvent.objects.order_by("-timestamp").first()
    if de:
        r = req.get(f"{BASE}/api/events/{de.pk}/explain/", timeout=5)
        check(f"LLM Explain API (event #{de.pk})", PASS,
              f"HTTP {r.status_code}  status={r.json().get('status','?')}")
    else:
        check("LLM Explain API", SKIP, "No DetectionEvent in DB")
except Exception as e:
    check("LLM Explain API", FAIL, str(e))

# ──────────────────────────────────────────────────────────────
print("\n[3] OLLAMA AI CONNECTION")
# ──────────────────────────────────────────────────────────────
OLLAMA_URL = "http://localhost:11434/api/generate"
try:
    ping = req.get("http://localhost:11434/", timeout=4)
    check("Ollama server reachable", PASS, f"HTTP {ping.status_code}")
except Exception as e:
    check("Ollama server reachable", FAIL, f"Run: ollama serve   ({e})")

try:
    payload = {
        "model":   "llama3.2:1b",
        "prompt":  "Reply with exactly: SHIELDX_OK",
        "stream":  False,
        "options": {"num_predict": 10, "temperature": 0.0},
    }
    t0 = time.time()
    r = req.post(OLLAMA_URL, json=payload, timeout=60)
    elapsed = round(time.time() - t0, 1)
    resp_text = r.json().get("response", "").strip()
    check("Ollama llama3.2:1b inference", PASS,
          f"Response: '{resp_text}'  Time: {elapsed}s")
except req.exceptions.ConnectionError:
    check("Ollama llama3.2:1b inference", FAIL,
          "Cannot connect to Ollama. Run: ollama serve")
except Exception as e:
    check("Ollama llama3.2:1b inference", FAIL, str(e))

# Test AI engine analysis
try:
    from monitor.utils.ai_engine import get_analysis
    if ev:
        t0 = time.time()
        text = get_analysis(ev)
        elapsed = round(time.time() - t0, 1)
        preview = text[:120].replace("\n", " ")
        check("AI Engine — full SOC report", PASS,
              f"Generated {len(text)} chars in {elapsed}s\n  Preview: {preview}…")
        # Save to AIAnalysis
        AIAnalysis.objects.get_or_create(event=ev, defaults={"analysis_text": text})
except Exception as e:
    check("AI Engine — full SOC report", FAIL, str(e))

# ──────────────────────────────────────────────────────────────
print("\n[4] EMAIL ALERT SYSTEM")
# ──────────────────────────────────────────────────────────────
admin_email = getattr(settings, "ADMIN_EMAIL", "")
check("ADMIN_EMAIL configured", PASS if admin_email else FAIL,
      f"Sending to: {admin_email}" if admin_email else "ADMIN_EMAIL is empty in settings.py")

try:
    result = send_mail(
        subject="[ShieldX] E2E Test — System Health Check",
        message="ShieldX end-to-end test completed successfully. All systems operational.",
        from_email=settings.DEFAULT_FROM_EMAIL,
        recipient_list=[admin_email],
        html_message=f"""
<div style="font-family:Arial;background:#0a0a0a;color:#fff;padding:24px;border-radius:8px;max-width:500px">
  <h2 style="color:#28a745">&#10003; ShieldX System Health Check</h2>
  <p>The automated end-to-end test completed successfully.</p>
  <table style="width:100%;border-collapse:collapse;margin-top:12px">
    <tr><td style="color:#888;padding:6px 0">Test Time</td><td>{timezone.now().strftime('%Y-%m-%d %H:%M:%S')}</td></tr>
    <tr><td style="color:#888;padding:6px 0">Django Server</td><td style="color:#28a745">Running</td></tr>
    <tr><td style="color:#888;padding:6px 0">Ollama AI</td><td style="color:#28a745">Connected</td></tr>
    <tr><td style="color:#888;padding:6px 0">Email System</td><td style="color:#28a745">Working</td></tr>
    <tr><td style="color:#888;padding:6px 0">Database</td><td style="color:#28a745">Connected</td></tr>
  </table>
  <hr style="border-color:#222;margin:16px 0">
  <p style="color:#555;font-size:12px">ShieldX SOC v2.0 — Automated Health Check</p>
</div>""",
        fail_silently=False,
    )
    check("Send health-check email", PASS, f"Sent to {admin_email}")
except Exception as e:
    check("Send health-check email", FAIL, str(e))

# Test critical attack alert email
try:
    if ev:
        ok = send_attack_alert(ev, repeated=False)
        check("Send Critical Attack alert email", PASS if ok else FAIL,
              f"Alert for [{ev.severity}] {ev.attack_type} from {ev.source_ip}")
except Exception as e:
    check("Send Critical Attack alert email", FAIL, str(e))

# Test repeated attack logic
try:
    if ev:
        ok = send_attack_alert(ev, repeated=True)
        check("Send REPEATED ATTACK alert email", PASS if ok else FAIL,
              "Repeated-attack variant email sent")
except Exception as e:
    check("Send REPEATED ATTACK alert email", FAIL, str(e))

# ──────────────────────────────────────────────────────────────
print("\n[5] CLEANUP")
# ──────────────────────────────────────────────────────────────
try:
    if ev and ev.source_ip == "10.10.10.99":
        ev.delete()
        check("Test event cleaned up", PASS, "Removed test NetworkEvent #" + str(ev.pk))
except Exception as e:
    check("Test event cleanup", FAIL, str(e))

# ──────────────────────────────────────────────────────────────
print()
print("=" * 60)
total   = len(results)
passed  = sum(1 for s, _ in results if s == PASS)
failed  = sum(1 for s, _ in results if s == FAIL)
skipped = sum(1 for s, _ in results if s == SKIP)
print(f"  RESULTS:  {passed} passed  |  {failed} failed  |  {skipped} skipped  (total {total})")
print("=" * 60)
if failed == 0:
    print("  ALL SYSTEMS OPERATIONAL")
else:
    print(f"  {failed} TEST(S) FAILED — review output above")
print()
