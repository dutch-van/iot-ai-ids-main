# Replay-mode prototype delivery

## Delivery scope

This package is a **replay-mode IoT IDS prototype**, not a fully validated live
intrusion detection system. It includes the source, deployment configuration,
selected frozen family and binary model bundles, and validation documentation.

The ZIP intentionally excludes the raw CICIoT2023 files (about 8.9 GB),
virtual environments, caches, local databases, and `.env` secrets. The local
dataset manifest and raw-data acquisition instructions are included.

## Run the prototype

1. Extract the ZIP and open PowerShell in the project directory.
2. Copy `.env.example` to `.env` and replace `POSTGRES_PASSWORD` and
   `IDS_OPERATOR_TOKEN` with unique local values. Keep:
   - `DATA_SOURCE=replay`
   - `LIVE_FEATURE_COMPATIBILITY_APPROVED=false`
3. Start PostgreSQL and the backend:

   ```powershell
   docker compose -f deployment/docker-compose.yml up -d --build
   ```

4. Confirm `http://127.0.0.1:8000/health` reports `data_source` as `replay`
   and the database and detection model as ready.
5. In another PowerShell window, install the dashboard dependencies and run
   Streamlit:

   ```powershell
   python -m venv .venv
   .\.venv\Scripts\python.exe -m pip install -r src/frontend/requirements.txt
   .\.venv\Scripts\python.exe -m streamlit run src/frontend/app.py
   ```

   Open `http://localhost:8501`. To use a different backend URL, set
   `IDS_API_URL` before launching Streamlit.
6. Submit a valid 39-feature replay record to `POST /predict` to demonstrate
   inference, persistence, alert retrieval, and dashboard display. The raw
   dataset and sample record are not included in the package.
7. Stop the backend with
   `docker compose -f deployment/docker-compose.yml down`. This preserves the
   local PostgreSQL volume; use `down -v` only when intentionally removing
   that local database.

## Included validation evidence

- Selected frozen bundles and expected hashes in
  [`models/baseline-manifest.json`](../../models/baseline-manifest.json).
- Backend/PostgreSQL deployment evidence in
  [`postgresql-deployment.md`](../backend/postgresql-deployment.md).
- Dashboard replay-mode integration evidence in
  [`backend-integration-validation.md`](../frontend/backend-integration-validation.md).
- Historical benchmark metrics and diagnostic replay, explicitly marked as
  **not independently certified**, in
  [`benchmark-validation.md`](../ml/benchmark-validation.md).

The dashboard test suite passed 65 tests. In addition, all nine views were
rendered against an isolated PostgreSQL 16 Compose backend in replay mode,
and a replayed DDoS prediction and alert were displayed in the dashboard.

## Delivery boundaries

- Live inference is disabled. Do not set
  `LIVE_FEATURE_COMPATIBILITY_APPROVED=true` without separate feature-semantic
  validation and approval.
- Benchmark results are historical or diagnostic evidence only. The original
  per-file training/test assignments were not recovered, so independent
  holdout performance is not certified.
- Live WebSocket event delivery was not verified.
- TShark/Mosquitto traffic generation, packet capture, and end-to-end testbed
  operation were not validated.
- The original SciPy and joblib training versions are unknown; the recorded
  runtime establishes compatibility, not historical provenance.
