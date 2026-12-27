# What the Dashboard Needs from the API

**Status: proposal from Okba, to be agreed with MCYT and reviewed by Fateh** (textbook section 10.4).

The dashboard uses only the endpoints in textbook table 5.1. The textbook does not define most response bodies, so this page proposes them. `src/frontend/mock_api/` is a working example of every one, and `src/frontend/services/schemas.py` lists the exact fields. Fields marked *optional* may be missing; the page then says "Not reported".

## To decide together

1. **URL prefix.** The textbook uses `/alerts`; `docs/architecture/contracts.md` uses `/api/v1/predict`. Either works: set the prefix in `IDS_API_URL`.
2. **Field names.** The textbook has `attack_family` and `created_at`; `contracts.md` has `attack_class` and `timestamp`. The dashboard accepts both, but one should be chosen.
3. **Explanations.** No endpoint is defined for SHAP results. The proposal adds them to `GET /alerts/{id}` and `GET /model/info`, so no new endpoint is needed.
4. **Data source.** The honest-replay rule needs the backend to say what it is showing. The proposal is `data_source` in `GET /health`.
5. **Operator access.** Status changes send `Authorization: Bearer <operator key>`. The backend must check it and answer 401 or 403 when it is not accepted.

## REST

| Request | Query | Response |
| --- | --- | --- |
| `GET /health` | | `status`, `data_source` (`live`, `replay` or `mock`), `version`, `uptime_seconds`, `components[]` with `name`, `status`, `detail` |
| `GET /model/info` | | `model_version`, `model_type`, `classification_type`, `feature_schema_version`, `dataset_version`, `created_at`, `classes[]`, *optional* `benchmark`, *optional* `explainability` |
| `GET /metrics` | `window` | `total_flows`, `benign_flows`, `malicious_flows`, `total_alerts`, `open_alerts`, `open_alerts_by_severity`, `alerts_by_status`, `class_distribution[]`, `inference_latency_ms` (`median`, `p95`), *optional* `confidence_histogram[]` |
| `GET /traffic/summary` | `window` | `bucket_seconds`, `timeline[]` (`start`, `benign`, `malicious`, `packets`, `bytes`), `attack_timeline[]` (`start`, `attack_family`, `count`), `protocols[]`, `top_sources[]` |
| `GET /alerts` | `status`, `severity`, `attack_family` (each repeatable), `search`, `since`, `sort`, `limit`, `offset` | `items[]`, `total`, `limit`, `offset` |
| `GET /alerts/{id}` | | the alert plus `prediction`, `flow`, *optional* `explanation`, `history[]` |
| `PATCH /alerts/{id}` | | body `{"status": "...", "note": "..."}`; returns the updated alert |

- `window` is `15m`, `1h`, `6h` or `24h`.
- `sort` is `created_at`, `severity` or `confidence`, with a leading `-` for descending.
- Times are ISO 8601 in UTC. Shares and confidences run from 0 to 1.
- Errors use the usual HTTP status codes. The dashboard never displays the error body.

`benchmark` holds `accuracy`, `precision`, `recall`, `macro_f1`, `attack_recall`, `false_positive_rate`, `per_class[]` and `confusion_matrix` (`labels`, `matrix` with true classes as rows).

`explanation` holds `method` and `contributions[]`: `feature`, `value`, `benign_reference`, `shap_value`. A positive SHAP value pushes towards the attack class. `explainability` holds `global_importance[]` and `summary[]`.

## Live events: `WS /ws/live`

Every message has the same envelope:

```json
{"type": "prediction", "timestamp": "2026-12-26T10:30:00Z", "data": {}}
```

| `type` | `data` | When |
| --- | --- | --- |
| `prediction` | The textbook's prediction object plus `protocol`, `source_device`, `source_ip`, `dest_device`, `dest_ip` | For each classified flow |
| `traffic` | `flows_per_second`, `malicious_per_second` | Once a second |
| `alert.created` | An alert, as in `GET /alerts` | When an alert is raised |
| `alert.updated` | The same alert with its new values | When its status changes |

Other types are ignored, so new ones can be added safely. Messages over 64 KB or outside this format are dropped and counted on the System status page.

The dashboard pings the server every 10 seconds and reconnects by itself, waiting up to 30 seconds between attempts. `timestamp` is also used to measure delivery delay (textbook table 11.3), so the two machines' clocks should agree.
