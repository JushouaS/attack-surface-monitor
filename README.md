# Attack Surface Monitor

Continuous internal attack surface monitoring, drift detection, and webhook alerting built with **Python 3.12**, **FastAPI**, **SQLAlchemy 2.0**, **PostgreSQL 16**, **Nmap**, **APScheduler**, and a **React + Vite + Tailwind CSS + Recharts** SecOps dashboard.

![Attack Surface Monitor Dashboard](docs/dashboard.png)

> [!CAUTION]
> **Authorized-Use & Safety Notice**
>
> Only scan hosts and networks that you own or have explicit written authorization to test. By default, this project seeds and scans only the isolated local Docker lab targets (`lab-web` and `lab-ssh`) on the private `scan_lab` bridge network. Never point the scanner at external or unauthorized infrastructure.

## Architecture

```mermaid
flowchart LR
    UI["React + Vite + Tailwind\nSecOps Dashboard (:5173)"] --> API["FastAPI monitor-api (:8000)\nSQLAlchemy 2.0 + APScheduler"]
    API --> DB[("PostgreSQL 16 (:5432)\ntargets · scans · open_ports · drift_events")]
    API --> NMAP["scanner.py\nnmap -sV + TLS expiry"]
    NMAP --> LAB["scan_lab Docker Network\nlab-web (:80) · lab-ssh (:2222)"]
    API --> DIFF["diff_engine.py\nBaseline & Drift Detection"]
    DIFF --> ALERT["alerter.py\nDiscord · Telegram · stdout dry-run"]
```

## Quickstart (1 Command)

1. Optional: copy `.env.example` to `.env` if you want to configure `DISCORD_WEBHOOK_URL` or `TELEGRAM_BOT_TOKEN` + `TELEGRAM_CHAT_ID` (never commit real secrets).
2. Start the full stack:

```bash
docker compose up -d --build
```

Services:
- **SecOps Dashboard**: `http://localhost:5173`
- **FastAPI Backend & Docs**: `http://localhost:8000` (`http://localhost:8000/docs`)
- **PostgreSQL 16**: `localhost:5432`
- **Isolated Demo Targets (`scan_lab`, internal only)**: `lab-web:80` and `lab-ssh:2222`

On first startup, `monitor-api` automatically seeds `lab-web` and `lab-ssh` and schedules background scans via `APScheduler` (`SCAN_INTERVAL_MINUTES=60`).

## Simulating a Live Drift Event

Trigger a real `PORT_OPENED` alert on `lab-web` in seconds:

```bash
# 1. Opens temporary port 8080/tcp inside asm-lab-web and triggers a scan
python scripts/simulate_drift.py

# 2. Clean up temporary port 8080/tcp and trigger a scan (fires PORT_CLOSED)
python scripts/simulate_drift.py --cleanup
```

Refresh `http://localhost:5173` to view the updated open-port badges, KPI counters, Recharts breakdown, and expandable JSON drift event timeline.

## Running Backend Tests

```bash
cd monitor-api
pytest -v
```
