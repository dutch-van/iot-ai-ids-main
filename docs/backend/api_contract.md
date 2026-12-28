# Backend API Contract

This document describes the REST and WebSocket interface implemented in `src/backend/` for the IoT AI IDS platform.

## Base URL and Conventions

- Default local URL: `http://127.0.0.1:8000`
- Root paths follow Table 5.1 of the project engineering plan and match the dashboard contract in `docs/frontend/api-requirements.md`.
- Timestamps are ISO 8601 strings in UTC.
- Protected endpoints require `Authorization: Bearer <IDS_OPERATOR_TOKEN>`.
- Field names use `attack_family` and `created_at`.

## REST Endpoints

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `GET` | `/health` | No | Service status, active `data_source` (`live` or `replay`), DB and model readiness |
| `GET` | `/model/info` | No | Loaded model metadata, classes, schema version, optional benchmark and explainability |
| `POST` | `/predict` | No | Validate and classify one flow record; persists flow, prediction, and alert |
| `POST` | `/predict/batch` | No | Validate and classify a batch of flow records (`max_batch_size` enforced) |
| `GET` | `/alerts` | No | Paginated alerts with `status`, `severity`, `attack_family`, `search`, `since`, `sort`, `limit`, `offset` |
| `GET` | `/alerts/{alert_id}` | No | Expanded alert detail with linked prediction, flow, optional explanation, and history |
| `PATCH` | `/alerts/{alert_id}` | Bearer | Update alert status (`new`, `acknowledged`, `resolved`, `false_positive`) and optional note |
| `GET` | `/metrics` | No | Flow counts, alert counts, class distribution, latency percentiles, confidence histogram (`window=15m\|1h\|6h\|24h`) |
| `GET` | `/traffic/summary` | No | Time-bucketed traffic and attack timelines, protocol totals, top source hosts (`window=15m\|1h\|6h\|24h`) |

## WebSocket Endpoint

- Path: `WS /ws/live`
- Envelope format:

```json
{"type": "prediction", "timestamp": "2026-12-26T10:30:00Z", "data": {}}
```

- Event types emitted: `hello`, `prediction`, `alert.created`, `alert.updated`.

## Model Artifact Bundle

The inference service loads the following files from `MODEL_PATH` (default: `models/artifacts`):

- `classifier.joblib`
- `preprocessor.joblib`
- `label_mapping.json`
- `feature_schema.json`
- `threshold_config.json`
- `model_metadata.json`

When any required artifact is missing, `GET /health` reports the detection model component as `not_configured` and `POST /predict` returns `503 Service Unavailable`.

## Error Codes

- `401`: Missing bearer token on protected endpoint
- `403`: Invalid bearer token on protected endpoint
- `404`: Alert not found
- `409`: Duplicate `flow_id` submitted to `/predict`
- `413`: Batch exceeds configured `max_batch_size`
- `422`: Request validation error, schema mismatch, missing feature, or non-finite value
- `503`: Model artifacts are not loaded
