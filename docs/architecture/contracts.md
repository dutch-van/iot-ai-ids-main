# Architecture Contracts

This document records the implemented offline feature and API contracts, and distinguishes them from the still-unverified live feature contract.

## 1. CICIoT2023 Feature Schema

The offline benchmark uses the 39 ordered numeric features defined in [`src/ml/schema.py`](../../src/ml/schema.py), schema version `1.0`. The audited CSVs have no label column; the training pipeline derives labels from the parent folder. Rows represent fixed-size packet-window statistics.

The training pipeline requires the exact feature columns, converts values to numeric, drops rows with non-finite values, and fits `StandardScaler` on training rows only. It splits by source CSV and samples in bounded chunks. See the [dataset profile](../data/dataset_profile.md) and [ML training guide](../ml/training-guide.md).

## 2. Live Feature Compatibility

The TShark-backed candidate extractor uses the same feature names, but that does not establish semantic compatibility. The [compatibility report](../data/live-feature-compatibility.md) records a reference reproduction against a pinned public mirror and identifies material differences in windowing and feature calculations.

**Status:** Offline schema audited; candidate live features are not approved for frozen-model inference. Do not submit candidate output to `/predict` until source provenance and feature semantics pass the documented acceptance gate.

## 3. Backend Model Artifact Contract

The trainer exports the six files required by the backend:

- `classifier.joblib`
- `preprocessor.joblib`
- `label_mapping.json`
- `feature_schema.json`
- `threshold_config.json`
- `model_metadata.json`

It also writes `evaluation.json`. The local family and binary bundles are identified by [`models/baseline-manifest.json`](../../models/baseline-manifest.json); model binaries are excluded from version control. With only `MODEL_PATH` configured, the backend retains single-bundle behavior. Setting `BINARY_MODEL_PATH` selects hierarchical inference: the binary bundle must declare task `binary`, the `MODEL_PATH` bundle must declare task `family`, and the family bundle runs only for attacks. Both bundles must load and match on ordered feature names, schema version, and dataset version.

**Status:** Hierarchical orchestration is implemented and mock-tested. Both frozen bundles now load through the production loader under CPython 3.14.7, NumPy 2.6.0, pandas 3.1.2, scikit-learn 1.10.0, SciPy 1.18.1, and joblib 1.6.0; representative offline samples produced binary and family predictions. The model metadata does not record the original SciPy/joblib versions, so this is verified compatibility, not proof of the complete original serialization environment. If the family model predicts benign after the binary model predicts attack, the result remains an attack with class `Attack (family unresolved)`. When both stages return probabilities, final class probabilities are composed from the binary benign/attack probability and the family-stage distribution; confidence is the composed score for the selected class. Without probabilities from either stage, confidence is the lower stage confidence. See the [runtime validation report](../ml/model-runtime-validation.md) for sample outputs and remaining scope limits.

## 4. Prediction API Contract

The implemented routes are:

- `POST /predict` — one flow record.
- `POST /predict/batch` — a bounded batch of flow records.
- `GET /model/info` — active bundle metadata and benchmark summary.

`FlowRecordInput` contains `schema_version`, `flow_id`, `timestamp`, `protocol`, `source`, `destination`, `packets`, `bytes`, and a `features` mapping. Feature values must be finite. Inference checks the schema version and required feature names before applying the bundle's preprocessor and classifier. The response includes `predicted_class`, `is_attack`, `confidence`, optional `probabilities`, `model_version`, and `inference_latency_ms`, plus flow and alert metadata.

**Status:** Hierarchical inference is enabled when `BINARY_MODEL_PATH` is set; Compose defaults it to the selected binary bundle, while direct application settings can still use single-bundle mode. Real-model API tests exercise normal application startup with offline benchmark rows and SQLite persistence. PostgreSQL 18.1 integration tests validate migrations, restart persistence, concurrent alert grouping, and rollback; the Compose Linux backend and PostgreSQL 16.16 deployment also passed migration, health, real-model replay, restart, concurrency, and failure-path checks. Non-finite request validation returns a sanitized `422` without echoing raw feature values. With `DATA_SOURCE=live`, prediction routes return `503` unless `LIVE_FEATURE_COMPATIBILITY_APPROVED=true`; keep that flag false until the compatibility gate passes. See the [real-model API tests](../../tests/backend/test_real_model_api.py), [PostgreSQL deployment report](../backend/postgresql-deployment.md), and [runtime validation report](../ml/model-runtime-validation.md).

## 5. Alert and Live Event Contract

Prediction results are persisted with the input flow. The alert manager applies the configured deduplication window and status transitions. Prediction and alert events are published to the live WebSocket hub. See the schemas in `src/backend/schemas/` and the endpoint tests in `tests/backend/`.

## 6. Open Integration Gates

1. Establish verified CICIoT2023 supplementary-source provenance and resolve the live candidate's semantic differences, or keep live inference disabled.
2. Run the isolated testbed with Docker, Mosquitto, and TShark; capture representative traffic and validate extraction.
3. Recover original SciPy/joblib provenance if an exact training-environment reproduction is required; the compatible runtime currently validated is pinned in `requirements-model-runtime.txt`.
4. Run broader real-model evaluation on held-out data; database deployment validation does not establish full benchmark behavior.
5. Reconcile the final API contract with dashboard behavior and verify database-backed end-to-end flows.
