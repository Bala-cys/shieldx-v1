import django, os, sys
sys.path.insert(0, '.')
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'shieldx.settings')
django.setup()

from django.core.mail import send_mail
from django.conf import settings

print("="*50)
print(f"From : {settings.EMAIL_HOST_USER}")
print(f"To   : {settings.ADMIN_EMAIL}")
print(f"Host : {settings.EMAIL_HOST}:{settings.EMAIL_PORT}")
print("="*50)

html = """
<div style="font-family:Arial,sans-serif;background:#0a0a0a;color:#fff;padding:30px;border-radius:10px;max-width:500px;">
  <h2 style="color:#ff2b2b;margin-top:0;">&#128737; ShieldX Alert — Email Test</h2>
  <p>This is a <strong>test email</strong> from the ShieldX SOC Dashboard.</p>
  <p>If you received this, email alerts are working correctly!</p>
  <table style="width:100%;border-collapse:collapse;margin-top:16px;">
    <tr><td style="color:#aaa;padding:6px 0;">Sender</td><td>shielx4@gmail.com</td></tr>
    <tr><td style="color:#aaa;padding:6px 0;">Recipient</td><td>balainfosec7@gmail.com</td></tr>
    <tr><td style="color:#aaa;padding:6px 0;">Status</td><td style="color:#28a745;">Active</td></tr>
  </table>
  <hr style="border-color:#2a2a2a;margin:20px 0;">
  <p style="color:#555;font-size:12px;">ShieldX v2.0 &mdash; Security Operations Center</p>
</div>
"""

try:
    result = send_mail(
        subject="[ShieldX] Email Alert Test - SOC Dashboard",
        message="This is a test email from ShieldX SOC Dashboard. Email alerts are working correctly!",
        from_email=settings.DEFAULT_FROM_EMAIL,
        recipient_list=[settings.ADMIN_EMAIL],
        html_message=html,
        fail_silently=False,
    )
    print(f"\nSUCCESS! Test email sent to {settings.ADMIN_EMAIL}")
    print("Check your inbox at balainfosec7@gmail.com")
except Exception as e:
    print(f"\nERROR: {e}")
