"""Pytest fixtures for backend API integration tests."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pytest
from fastapi.testclient import TestClient
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler

SRC_ROOT = Path(__file__).resolve().parents[2] / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))


@pytest.fixture()
def model_artifact_dir(tmp_path: Path) -> Path:
    """Create a temporary serialized model artifact bundle for testing."""
    artifact_dir = tmp_path / "artifacts"
    artifact_dir.mkdir()

    # Train a tiny deterministic classifier separating low vs high feature values
    X = np.array([[1.0, 2.0], [2.0, 3.0], [100.0, 200.0], [120.0, 250.0]], dtype=np.float64)
    y = np.array([0, 0, 1, 1])
    scaler = StandardScaler().fit(X)
    clf = LogisticRegression(random_state=42).fit(scaler.transform(X), y)

    joblib.dump(clf, artifact_dir / "classifier.joblib")
    joblib.dump(scaler, artifact_dir / "preprocessor.joblib")
    (artifact_dir / "label_mapping.json").write_text(
        json.dumps({"0": "Benign", "1": "DDoS"}),
        encoding="utf-8",
    )
    (artifact_dir / "feature_schema.json").write_text(
        json.dumps({"schema_version": "1.0", "features": ["flow_duration", "packet_rate"]}),
        encoding="utf-8",
    )
    (artifact_dir / "threshold_config.json").write_text(
        json.dumps({"attack_threshold": 0.5}),
        encoding="utf-8",
    )
    (artifact_dir / "model_metadata.json").write_text(
        json.dumps(
            {
                "model_version": "test-1.0",
                "model_type": "LogisticRegression",
                "classification_type": "binary",
                "dataset_version": "synthetic-test",
                "created_at": "2026-12-28T10:00:00Z",
            }
        ),
        encoding="utf-8",
    )
    return artifact_dir


@pytest.fixture()
def client(model_artifact_dir: Path) -> TestClient:
    """Return a TestClient wired to an isolated in-memory database and test model."""
    from backend.config import Settings
    from backend.main import create_app

    settings = Settings(
        database_url="sqlite:///:memory:",
        model_path=str(model_artifact_dir),
        data_source="replay",
        IDS_OPERATOR_TOKEN="test-secret-token",
        alert_dedup_window_seconds=60,
        max_batch_size=3,
    )
    app = create_app(settings)
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def unconfigured_client(tmp_path: Path) -> TestClient:
    """Return a TestClient with no model artifacts available."""
    from backend.config import Settings
    from backend.main import create_app

    settings = Settings(
        database_url="sqlite:///:memory:",
        model_path=str(tmp_path / "missing_artifacts"),
        data_source="live",
        IDS_OPERATOR_TOKEN="test-secret-token",
    )
    app = create_app(settings)
    with TestClient(app) as test_client:
        yield test_client
