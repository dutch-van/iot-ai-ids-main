# Frozen Model Runtime Validation

**Validated:** 2026-12-31  
**Scope:** Frozen-bundle loading, offline sample inference, SQLite integration, PostgreSQL 18.1 tests, and Compose PostgreSQL 16.16/Linux backend deployment validation; not a benchmark rerun or live-traffic validation.

## Runtime provenance

Both frozen bundles' metadata records:

| Package | Recorded training version |
|---|---:|
| CPython | 3.14.7 |
| NumPy | 2.6.0 |
| pandas | 3.1.2 |
| scikit-learn | 1.10.0 |

The recorded metadata and checked-in manifests do not identify the training versions of SciPy or joblib, and no original environment lock or `pip freeze` was available. Therefore the complete original serialization environment cannot be reconstructed from this repository alone.

A dedicated project `.venv` was created with CPython 3.14.7 and the four recorded package versions. The compatibility run used SciPy 1.18.1 and joblib 1.6.0, resolved because their original versions were not recorded. Both bundles loaded and predicted successfully with this combination. [`requirements-model-runtime.txt`](../../requirements-model-runtime.txt) pins the 37 model/backend runtime packages validated during recovery; that pin set matched the installed versions and `pip check` reported no broken requirements. Test-only tools are declared separately in [`requirements-dev.txt`](../../requirements-dev.txt). This is a verified compatible runtime, not proof that SciPy 1.18.1 or joblib 1.6.0 were used during training.

## Integrity and loading results

Before loading and again after inference, all 14 files in the selected family and family-aware binary bundles were checked against their SHA-256 entries in [`models/baseline-manifest.json`](../../models/baseline-manifest.json). The serialized estimator and preprocessor hashes are listed here; the manifest contains the hashes for the remaining bundle files. No selected model or preprocessor files were rewritten.

| Selected bundle | Model version | `classifier.joblib` SHA-256 | `preprocessor.joblib` SHA-256 | Production loader |
|---|---|---|---|---|
| Family (`models/artifacts`) | `ciciot2023-family-random_forest-20261229T133247Z` | `b6926fe68b290c306125caa4b203edf43d772b57b459d05a34aaef0037c0467f` | `20f3894ca39f747982692f4bc5610ea318a54b0f55a21df6e14e110232c5e410` | Loaded |
| Binary (`models/experiments/binary-rf-family-split`) | `ciciot2023-binary-random_forest-20261229T135654Z` | `db036cd943809b3f7eef90cd5ab2cab3a85c3d5df6cbd621b89222e6c01e0e62` | `a67873c7bc5dbce11d01912b260a1d1c6b8693ffafbdd5f489f982aa3f1ee936` | Loaded |

| Inference stage | Version | Sample result |
|---|---|---|
| Binary, standalone | `ciciot2023-binary-random_forest-20261229T135654Z` | DDoS sample → `Attack`, attack=true, confidence 1.000000 |
| Family, standalone | `ciciot2023-family-random_forest-20261229T133247Z` | DDoS sample → `DDoS`, attack=true, confidence 0.934824 |
| Binary → family | `hier-edf63f36f28103680886` | Benign sample → `Benign`, attack=false, confidence 0.999825; DDoS sample → `DDoS`, attack=true, confidence 0.934824 |

The cascade used the binary version above and the family version above. The benign sample came from `Benign_Final/BenignTraffic.pcap.csv`; the attack sample came from `DDoS-ACK_Fragmentation/DDoS-ACK_Fragmentation.pcap.csv`. In each CSV, the first finite row among the first ten parsed records was passed through the production inference services using the audited 39-feature order. The standalone binary result had probabilities `Attack=1.0`, `Benign=0.0`; the cascade's benign result had `Benign=0.999825`, `Attack=0.000175`.

The complete class-probability outputs below are the values returned by the production services (rounded to six decimal places):

```json
{
  "standalone_binary_ddos": {
    "prediction": "Attack",
    "confidence": 1.0,
    "probabilities": {"Benign": 0.0, "Attack": 1.0}
  },
  "standalone_family_ddos": {
    "prediction": "DDoS",
    "confidence": 0.934824,
    "probabilities": {
      "Benign": 0.002238,
      "DDoS": 0.934824,
      "DoS": 0.032652,
      "Recon": 0.000289,
      "Web-based": 0.006743,
      "Brute Force": 0.001002,
      "Spoofing": 0.0,
      "Mirai": 0.022251
    }
  },
  "hierarchical_benign": {
    "prediction": "Benign",
    "confidence": 0.999825,
    "probabilities": {"Benign": 0.999825, "Attack": 0.000175}
  },
  "hierarchical_ddos": {
    "prediction": "DDoS",
    "confidence": 0.934824,
    "probabilities": {
      "Benign": 0.0,
      "DDoS": 0.934824,
      "DoS": 0.032652,
      "Recon": 0.000289,
      "Web-based": 0.006743,
      "Brute Force": 0.001002,
      "Spoofing": 0.0,
      "Mirai": 0.022251,
      "Attack (family unresolved)": 0.002238
    }
  }
}
```

For a distribution with `k` reported classes, the validation bound for the rounded sum is `k * 0.5e-6 + k * math.ulp(1.0)`. This accounts for per-class six-decimal rounding plus floating-point summation error; outputs are checked as emitted and are not normalized or rewritten.

The rows above are representative smoke samples, not a benchmark evaluation. They do not establish calibration, full-dataset behavior, or live-feature compatibility.

## Application-level API and persistence integration

[`tests/backend/test_real_model_api.py`](../../tests/backend/test_real_model_api.py) uses `TestClient` with the normal `create_app` startup/lifespan, both selected frozen bundles, `DATA_SOURCE=replay`, and a fresh in-memory SQLite database. `LIVE_FEATURE_COMPATIBILITY_APPROVED` remains false throughout.

The integration cases verified:

- Startup loads both bundles and registers the hierarchical model version; `/health` and `/model/info` report readiness.
- Benign and DDoS benchmark rows sent to `POST /predict` return the expected class, attack verdict, confidence, and probabilities. The corresponding flows and predictions persist with the returned model version.
- The benign row creates no alert; the DDoS prediction creates an alert and initial history record. `GET /alerts` and `GET /alerts/{alert_id}` retrieve the persisted alert, prediction, features, and history.
- Missing either hierarchy component returns `503`; non-finite features and a schema mismatch return sanitized `422` responses without persistence; an in-memory injected estimator failure returns `500` without persistence.
- Probability sums are checked using the class-count-dependent six-decimal rounding bound above. The emitted values are not normalized or rewritten.

SQLite validation: `python -m pytest tests/backend -q` — **22 passed, 3 skipped** (the opt-in PostgreSQL tests were not enabled); `ruff check` passed for the changed Python files.

An isolated local PostgreSQL 18.1 cluster applied Alembic revision `9c1d55ed0c8d`. `alembic current` reported that revision at `head`, and `alembic check` found no pending operations. The opt-in PostgreSQL cases passed **3/3**, covering real-model API persistence across an application restart, eight concurrent same-source requests grouped into one alert with occurrence count eight, and rollback after an injected alert-persistence failure. The tests keep `LIVE_FEATURE_COMPATIBILITY_APPROVED=false` and use replay data. See the [PostgreSQL deployment report](../backend/postgresql-deployment.md) for setup and limitations.

The Linux backend image also built with CPython 3.14.7 and the pinned runtime (`pip check` clean). The Compose PostgreSQL image ran version 16.16; both services became healthy, the startup migration reached `9c1d55ed0c8d`, and the container-side `alembic check` found no schema drift. Real DDoS API prediction, alert retrieval after restarting the database and backend, and eight-request concurrent alert grouping passed. Duplicate submissions returned `409`; non-finite input returned sanitized `422` without persistence. Compose validation used replay mode and kept live compatibility approval false.

## Remaining gates

- Keep `LIVE_FEATURE_COMPATIBILITY_APPROVED=false`. Candidate live features remain unapproved and were not used in this test.
- Run broader real-model evaluation on held-out rows.
- Obtain the original SciPy/joblib versions if exact serialization-environment provenance is required.
- Docker, TShark, and Mosquitto operational validation remains separate and pending.
