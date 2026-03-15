# ShieldX — Cybersecurity SOC Dashboard

> Django 4.2 + Bootstrap 5 + Ollama AI · Local AI-powered Security Operations Center

---

## Features

- 🛡 **Real-time SOC Dashboard** — dark-theme monitoring interface at `/monitor/`
- 🤖 **AI Threat Analysis** — click "Explain" on any event for a full SOC report powered by `llama3.2:1b`
- 📧 **Email Alerts** — automatic HTML email for High/Critical events
- 📊 **Chart.js Traffic Chart** — packet volume over time with animated line chart
- 🔴 **Pulsing threat indicators** — animated red dots for Critical/High severity events
- ⚡ **Non-blocking LLM API** — `pending/ready` polling pattern so UI stays fast
- 🔢 **REST API** — full CRUD for events, IP blacklist/whitelist, and LLM endpoints

---

## Quick Start

### 1. Prerequisites

```bash
# Python 3.10+
pip install django djangorestframework requests

# Ollama running locally
ollama serve
ollama pull llama3.2:1b
```

### 2. Clone & Setup

```bash
cd d:\BALA\ShieldX\shieldx_django
python manage.py migrate
python seed_network_events.py   # seeds 12 demo NetworkEvents
```

### 3. Run the Server

```bash
python manage.py runserver
```

### 4. Open in Browser

| URL | Description |
|---|---|
| http://127.0.0.1:8000/monitor/ | **New SOC Dashboard** (main) |
| http://127.0.0.1:8000/ | Classic ShieldX dashboard |
| http://127.0.0.1:8000/api/status/ | Engine status + stats |
| http://127.0.0.1:8000/api/events/ | REST API — all events |
| http://127.0.0.1:8000/admin/ | Django Admin |

---

## Project Structure

```
shieldx_django/
├── shieldx/
│   ├── settings.py          ← Django config + email + templates
│   └── urls.py              ← Root URL router
├── monitor/
│   ├── models.py            ← NetworkEvent, AIAnalysis (+ DetectionEvent, IPReputation)
│   ├── views.py             ← REST API + SOC dashboard HTML views
│   ├── signals.py           ← Auto LLM explain + email alerts
│   ├── urls.py              ← All URL patterns
│   ├── utils/
│   │   ├── ai_engine.py     ← Ollama integration (llama3.2:1b)
│   │   └── email_alerts.py  ← HTML email alert logic
│   └── templates/monitor/
│       ├── base.html        ← SOC shell (sidebar, header, CSS)
│       └── dashboard.html   ← Main SOC dashboard
└── seed_network_events.py   ← Demo data seeder
```

---

## LLM AI Analysis

The AI generates a **6-section SOC report** for every threat:

| Section | What it contains |
|---|---|
| **Attack Summary** | 2-3 sentence description of the attack |
| **Attack Mechanism** | How the attack was executed |
| **Potential Impact** | Business and technical risk |
| **Indicators of Compromise** | What to look for (IPs, patterns) |
| **Recommended Mitigation** | Actionable firewall / network steps |
| **Severity Assessment** | Analyst-level risk rating |

Results are **cached in the `AIAnalysis` model** so subsequent clicks return instantly.

---

## Email Alerts

Triggered automatically via Django signal when a `High` or `Critical` `NetworkEvent` is created.

Configure via environment variables:
```bash
set EMAIL_HOST_USER=your.gmail@gmail.com
set EMAIL_HOST_PASSWORD=your-app-password
set ADMIN_EMAIL=recipient@example.com
```

Or create `files/email_config.ini`:
```ini
[smtp]
host = smtp.gmail.com
port = 587
use_tls = True
username = your@gmail.com
password = app-password
from_address = shieldx@yourdomain.com

[alerts]
admin_email = admin@yourdomain.com
```

---

## REST API Reference

| Endpoint | Method | Description |
|---|---|---|
| `/api/events/` | GET | List all detection events |
| `/api/events/summary/` | GET | Aggregated stats by attack type |
| `/api/events/<id>/explain/` | GET | LLM threat explanation (pending/ready) |
| `/api/events/<id>/re-explain/` | POST | Force fresh AI analysis |
| `/api/events/campaign/` | GET | Campaign pattern analysis |
| `/api/ips/blacklist/` | GET | All blacklisted IPs |
| `/api/ips/whitelist/` | GET | All whitelisted IPs |
| `/api/ips/blacklist/<ip>/block/` | POST | Block an IP |
| `/api/ips/blacklist/<ip>/unblock/` | DELETE | Unblock an IP |
| `/api/status/` | GET | Engine status + stats |

---

## Performance Notes

- `llama3.2:1b` on CPU: **~30 seconds** per analysis
- All LLM endpoints are **non-blocking** — first call returns `"status": "pending"` in < 1 second
- Poll the same endpoint every 30s until `"status": "ready"`
- Results are cached in the database after first generation

---

*ShieldX v2.0 — Django + Ollama local AI · No external API keys required*
