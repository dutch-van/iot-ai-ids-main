# Backend Service (`src/backend/`)

FastAPI REST and WebSocket backend for the IoT AI Intrusion Detection System.

## Run Locally

From the repository root:

```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --app-dir src --port 8000 --reload
```

Open interactive API documentation at `http://127.0.0.1:8000/docs`.

## Environment Variables

- `DATABASE_URL`: PostgreSQL URL in deployment (e.g. `postgresql+psycopg://user:pass@localhost:5432/iot_ids`). Defaults to `sqlite:///./iot_ids_local.db` when unset.
- `MODEL_PATH`: Path to the serialized model artifact directory (default: `models/artifacts`).
- `BINARY_MODEL_PATH`: Optional binary-stage artifact directory. When set, `MODEL_PATH` is used as the family stage and both bundles must share the same feature schema.
- `DATA_SOURCE`: `live` or `replay` (default: `live`).
- `LIVE_FEATURE_COMPATIBILITY_APPROVED`: Must remain `false` until candidate live features pass the documented compatibility gate; live prediction routes return `503` while it is false.
- `IDS_OPERATOR_TOKEN`: Bearer token required for `PATCH /alerts/{alert_id}` (default: `lab-operator` for local dev).
- `LOG_LEVEL`: Logging verbosity (default: `INFO`).

## Run with Docker Compose

From `deployment/`:

```powershell
docker compose up --build
```
