# School Demo Runbook

Short step-by-step guide so every teammate can clone the repo and run their service cleanly.

## Prerequisites

- Docker Desktop running (for backend + PostgreSQL 16)
- Python 3.11+ with `.venv` (for dashboard and demo scripts)
- Local `models/` bundles copied into:
  - `models/artifacts/` (8-class family model)
  - `models/experiments/binary-rf-family-split/` (binary model)
  *(Model binaries are gitignored and distributed separately.)*

## 1. Configure `.env` (Backend PC)

```powershell
Copy-Item .env.example .env
```

Set unique values for `POSTGRES_PASSWORD` and `IDS_OPERATOR_TOKEN`, and keep:

```env
DATA_SOURCE=replay
LIVE_FEATURE_COMPATIBILITY_APPROVED=false
```

## 2. Start Backend + PostgreSQL 16

```powershell
docker compose -f deployment/docker-compose.yml up -d --build
```

Verify `http://127.0.0.1:8000/health` reports:
- `status`: `"ok"`
- `data_source`: `"replay"`
- `Database`: `"ok"`
- `Detection model`: `"ok"` (`hier-...`)

## 3. Start Streamlit SOC Dashboard

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r src/frontend/requirements.txt
.\.venv\Scripts\python.exe -m streamlit run src/frontend/app.py
```

Open `http://localhost:8501`. If the backend is on another PC, set `$env:IDS_API_URL="http://<BACKEND-IP>:8000"` first.

## 4. Trigger Replay Demo Events (Benign + Attack Scenarios)

On a machine with `data/raw/` CICIoT2023 CSVs:

```powershell
.\.venv\Scripts\python.exe scripts/replay_demo.py --api-url http://127.0.0.1:8000/predict --repeats 1
```

This replays real finite 39-feature rows (`Benign_Final`, `DDoS-ICMP_Flood`, `DoS-UDP_Flood`, `Mirai-greeth_flood`, `Recon-PortScan`) so the dashboard updates with real predictions and alerts.

## 5. Optional: Live Capture + Candidate 39-Feature Extraction

Uses TShark and the repo's own `src/data_engineering/pcap_features.py` extractor (no external `flow-feature` repo required):

```powershell
.\.venv\Scripts\python.exe src/network/flow_extraction/capture_and_send.py -i <INTERFACE> -d 30 --dry-run
```

Omit `--dry-run` only after live-feature compatibility is formally approved (`LIVE_FEATURE_COMPATIBILITY_APPROVED=true`).
