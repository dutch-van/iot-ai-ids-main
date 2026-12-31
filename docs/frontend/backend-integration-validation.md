# Dashboard-to-backend integration validation

## Result

The dashboard's REST-backed pages were validated against the deployed backend
in an isolated PostgreSQL 16 Compose stack running in **replay mode**. This
validates the tested dashboard/API workflow, not live traffic or the complete
WP6 real-time acceptance gate.

## Setup and checks

- Started the Compose backend with a disposable project, database volume, and
  loopback-only host port. The database volume and containers were removed
  after the check.
- Set `DATA_SOURCE=replay` and kept
  `LIVE_FEATURE_COMPATIBILITY_APPROVED=false`. Health reported the database
  connected and the hierarchical detection model loaded.
- Confirmed the dashboard's REST contract against the running backend:
  `/health`, `/model/info`, `/metrics`, `/traffic/summary`, and `/alerts`.
- Submitted one finite 39-feature DDoS row from the local CICIoT2023 CSV
  through `POST /predict`. The backend returned a DDoS prediction and alert;
  alert retrieval returned the matching prediction, and metrics reported one
  flow and one malicious flow.
- Rendered all nine Streamlit views with `AppTest` against that backend. Every
  view completed without a Streamlit exception or displayed API error. The
  alerts list and incident detail rendered the replay-created alert.
- The existing frontend suite passed: **65 passed** (`pytest tests/frontend -q`).
  These suite tests use the mock API; the nine-view smoke check above used the
  Compose backend.

## Limits

- No live-feature compatibility was asserted; live prediction remained
  disabled.
- Rendering the live-monitoring page did not verify delivery or display of a
  real-time WebSocket event.
- No TShark/Mosquitto traffic generation, packet capture, or end-to-end
  testbed data was used.
- This result does not certify benchmark independence or operational
  readiness of the full IoT IDS.
