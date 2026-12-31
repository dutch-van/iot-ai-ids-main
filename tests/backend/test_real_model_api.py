"""Application-level API tests using the selected frozen model bundles."""

from __future__ import annotations

import csv
import json
import math
import os
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from itertools import islice
from pathlib import Path
from typing import Any

import numpy as np
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.engine import make_url

PROJECT_ROOT = Path(__file__).resolve().parents[2]
FAMILY_BUNDLE = PROJECT_ROOT / "models" / "artifacts"
BINARY_BUNDLE = PROJECT_ROOT / "models" / "experiments" / "binary-rf-family-split"
BENIGN_CSV = PROJECT_ROOT / "data" / "raw" / "Benign_Final" / "BenignTraffic.pcap.csv"
DDOS_CSV = (
    PROJECT_ROOT
    / "data"
    / "raw"
    / "DDoS-ACK_Fragmentation"
    / "DDoS-ACK_Fragmentation.pcap.csv"
)


def _settings(
    *,
    model_path: Path = FAMILY_BUNDLE,
    binary_model_path: Path = BINARY_BUNDLE,
    database_url: str = "sqlite://",
):
    from backend.config import Settings

    return Settings(
        database_url=database_url,
        model_path=str(model_path),
        binary_model_path=str(binary_model_path),
        data_source="replay",
        live_feature_compatibility_approved=False,
        IDS_OPERATOR_TOKEN="real-model-api-test-token",
    )


def _payload(
    flow_id: str,
    features: dict[str, float],
    schema_version: str = "1.0",
    device_id: str = "real-model-test-device",
    source_ip: str = "192.0.2.10",
) -> dict[str, Any]:
    packets = 1500 if flow_id.startswith("real-ddos") else 50
    return {
        "schema_version": schema_version,
        "flow_id": flow_id,
        "timestamp": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "protocol": "TCP",
        "source": {"device_id": device_id, "ip": source_ip, "port": 51234},
        "destination": {
            "device_id": "test-mqtt-broker",
            "ip": "192.0.2.20",
            "port": 1883,
        },
        "packets": packets,
        "bytes": packets * 128,
        "features": features,
    }


def _sample_payload(
    client: TestClient,
    csv_path: Path,
    flow_id: str,
    device_id: str,
    source_ip: str = "192.0.2.10",
) -> dict[str, Any]:
    inference = client.app.state.inference_service
    assert len(inference.feature_names) == 39

    with csv_path.open(encoding="utf-8-sig", newline="") as source:
        records = csv.DictReader(source)
        for record in islice(records, 10):
            try:
                features = {
                    name: float(record[name]) for name in inference.feature_names
                }
            except (KeyError, TypeError, ValueError):
                continue
            if all(math.isfinite(value) for value in features.values()):
                return _payload(
                    flow_id,
                    features,
                    schema_version=inference.feature_schema_version,
                    device_id=device_id,
                    source_ip=source_ip,
                )

    pytest.fail(
        f"No finite 39-feature row found in the first ten records of {csv_path}"
    )


def _assert_prediction_probabilities(body: dict) -> None:
    probabilities = body["probabilities"]
    assert probabilities
    class_count = len(probabilities)
    tolerance = class_count * 0.5e-6 + class_count * math.ulp(1.0)
    assert abs(math.fsum(probabilities.values()) - 1.0) <= tolerance
    assert all(0.0 <= score <= 1.0 for score in probabilities.values())
    assert body["confidence"] == pytest.approx(
        probabilities[body["predicted_class"]], abs=1e-6
    )


def _test_source_ip() -> str:
    token = uuid.uuid4().int
    return f"198.18.{(token >> 8) & 0xFF}.{1 + token % 254}"


@pytest.fixture
def real_model_client() -> Iterator[TestClient]:
    if not all(
        (bundle / "classifier.joblib").is_file()
        for bundle in (FAMILY_BUNDLE, BINARY_BUNDLE)
    ):
        pytest.skip("Selected local frozen-model bundles are not available.")

    from backend.main import create_app

    app = create_app(_settings())
    with TestClient(app) as client:
        inference = client.app.state.inference_service
        assert inference.is_ready, inference.load_error
        yield client


def test_real_hierarchical_api_persists_predictions_and_retrieves_alerts(
    real_model_client: TestClient,
) -> None:
    from backend.database.models import (
        AlertHistoryRecord,
        AlertRecord,
        FlowRecord,
        ModelVersionRecord,
        PredictionRecord,
    )

    client = real_model_client
    inference = client.app.state.inference_service
    assert client.app.state.settings.live_feature_compatibility_approved is False
    if not all(path.is_file() for path in (BENIGN_CSV, DDOS_CSV)):
        pytest.skip("Representative local benchmark CSV rows are not available.")

    health = client.get("/health")
    assert health.status_code == 200
    model_component = next(
        item
        for item in health.json()["components"]
        if item["name"] == "Detection model"
    )
    assert model_component["status"] == "ok"

    model_info = client.get("/model/info")
    assert model_info.status_code == 200
    assert model_info.json()["model_version"] == inference.model_version
    assert model_info.json()["classification_type"] == "hierarchical"
    assert model_info.json()["benchmark"]["component_model_versions"] == {
        "binary": inference.binary_model.model_version,
        "family": inference.family_model.model_version,
    }

    benign_payload = _sample_payload(
        client, BENIGN_CSV, "real-benign-flow", "real-benign-device"
    )
    attack_payload = _sample_payload(
        client, DDOS_CSV, "real-ddos-flow", "real-ddos-device"
    )

    benign_response = client.post("/predict", json=benign_payload)
    assert benign_response.status_code == 200, benign_response.text
    benign = benign_response.json()
    assert benign["predicted_class"] == "Benign"
    assert benign["is_attack"] is False
    assert benign["confidence"] == pytest.approx(0.999825)
    assert benign["alert_id"] is None
    assert benign["model_version"] == inference.model_version
    _assert_prediction_probabilities(benign)

    attack_response = client.post("/predict", json=attack_payload)
    assert attack_response.status_code == 200, attack_response.text
    attack = attack_response.json()
    assert attack["predicted_class"] == "DDoS"
    assert attack["is_attack"] is True
    assert attack["confidence"] == pytest.approx(0.934824)
    assert attack["alert_id"]
    assert attack["model_version"] == inference.model_version
    _assert_prediction_probabilities(attack)

    with client.app.state.session_factory() as session:
        assert session.get(FlowRecord, benign_payload["flow_id"]) is not None
        persisted_attack_flow = session.get(FlowRecord, attack_payload["flow_id"])
        assert persisted_attack_flow is not None
        assert persisted_attack_flow.features == attack_payload["features"]

        benign_prediction = session.scalar(
            select(PredictionRecord).where(
                PredictionRecord.flow_id == benign_payload["flow_id"]
            )
        )
        attack_prediction = session.scalar(
            select(PredictionRecord).where(
                PredictionRecord.flow_id == attack_payload["flow_id"]
            )
        )
        assert benign_prediction is not None
        assert benign_prediction.is_attack is False
        assert benign_prediction.probabilities == benign["probabilities"]
        assert attack_prediction is not None
        assert attack_prediction.predicted_class == "DDoS"
        assert attack_prediction.probabilities == attack["probabilities"]
        assert attack_prediction.model_version == inference.model_version

        alert_record = session.get(AlertRecord, attack["alert_id"])
        assert alert_record is not None
        assert alert_record.attack_family == "DDoS"
        assert alert_record.severity == "critical"
        history = session.scalars(
            select(AlertHistoryRecord).where(
                AlertHistoryRecord.alert_id == attack["alert_id"]
            )
        ).all()
        assert [entry.status for entry in history] == ["new"]
        alert_rows = session.scalars(select(AlertRecord)).all()
        assert [item.alert_id for item in alert_rows] == [attack["alert_id"]]
        assert session.get(ModelVersionRecord, inference.model_version) is not None

    alert_page = client.get(
        "/alerts", params={"attack_family": "DDoS", "search": "real-ddos-device"}
    )
    assert alert_page.status_code == 200
    page = alert_page.json()
    assert page["total"] == 1
    assert page["items"][0]["alert_id"] == attack["alert_id"]
    assert page["items"][0]["confidence"] == pytest.approx(attack["confidence"])

    alert_detail = client.get(f"/alerts/{attack['alert_id']}")
    assert alert_detail.status_code == 200
    detail = alert_detail.json()
    assert detail["prediction"]["predicted_class"] == "DDoS"
    assert detail["prediction"]["probabilities"] == attack["probabilities"]
    assert detail["flow"]["features"] == attack_payload["features"]
    assert [item["status"] for item in detail["history"]] == ["new"]


def test_real_model_api_rejects_malformed_and_incompatible_requests_without_persisting(
    real_model_client: TestClient,
) -> None:
    from backend.database.models import FlowRecord, PredictionRecord

    client = real_model_client
    inference = client.app.state.inference_service
    zero_features = {name: 0.0 for name in inference.feature_names}

    nonfinite_payload = _payload("real-nonfinite-flow", dict(zero_features))
    nonfinite_payload["features"][inference.feature_names[0]] = math.nan
    nonfinite_response = client.post(
        "/predict",
        content=json.dumps(nonfinite_payload),
        headers={"Content-Type": "application/json"},
    )
    assert nonfinite_response.status_code == 422
    nonfinite_errors = nonfinite_response.json()["detail"]
    assert "finite" in nonfinite_errors[0]["msg"].lower()
    assert "input" not in nonfinite_errors[0]
    assert "ctx" not in nonfinite_errors[0]

    schema_payload = _payload(
        "real-wrong-schema-flow", zero_features, schema_version="9.9"
    )
    schema_response = client.post("/predict", json=schema_payload)
    assert schema_response.status_code == 422
    assert "schema version mismatch" in schema_response.text.lower()

    with client.app.state.session_factory() as session:
        for flow_id in ("real-nonfinite-flow", "real-wrong-schema-flow"):
            assert session.get(FlowRecord, flow_id) is None
            assert (
                session.scalar(
                    select(PredictionRecord).where(PredictionRecord.flow_id == flow_id)
                )
                is None
            )


@pytest.mark.parametrize("missing_role", ["binary", "family"])
def test_real_model_api_reports_unavailable_hierarchical_bundle(
    tmp_path: Path,
    missing_role: str,
) -> None:
    from backend.main import create_app

    if not all(
        (bundle / "classifier.joblib").is_file()
        for bundle in (FAMILY_BUNDLE, BINARY_BUNDLE)
    ):
        pytest.skip("The non-missing selected frozen-model bundle is not available.")

    missing_bundle = tmp_path / f"missing-{missing_role}"
    model_path = missing_bundle if missing_role == "family" else FAMILY_BUNDLE
    binary_model_path = missing_bundle if missing_role == "binary" else BINARY_BUNDLE
    app = create_app(
        _settings(model_path=model_path, binary_model_path=binary_model_path)
    )

    with TestClient(app) as client:
        inference = client.app.state.inference_service
        assert inference.is_ready is False
        response = client.post(
            "/predict",
            json=_payload(f"missing-{missing_role}-flow", {"feature": 1.0}),
        )
        assert response.status_code == 503
        assert "Missing model artifacts" in response.json()["detail"]


def test_real_model_api_surfaces_inference_failure_without_persisting(
    real_model_client: TestClient,
) -> None:
    from backend.database.models import AlertRecord, FlowRecord, PredictionRecord
    from backend.services.inference import HierarchicalInferenceService

    client = real_model_client
    inference = client.app.state.inference_service
    assert isinstance(inference, HierarchicalInferenceService)

    class FailingClassifier:
        def predict(self, features: np.ndarray) -> np.ndarray:
            raise RuntimeError(
                f"simulated estimator failure for {features.shape[0]} sample(s)"
            )

    inference.binary_model.classifier = FailingClassifier()
    payload = _payload(
        "real-inference-failure-flow",
        {name: 0.0 for name in inference.feature_names},
        schema_version=inference.feature_schema_version,
    )
    response = client.post("/predict", json=payload)

    assert response.status_code == 500
    assert "simulated estimator failure" in response.json()["detail"]
    with client.app.state.session_factory() as session:
        assert session.get(FlowRecord, payload["flow_id"]) is None
        assert (
            session.scalar(
                select(PredictionRecord).where(
                    PredictionRecord.flow_id == payload["flow_id"]
                )
            )
            is None
        )
        assert session.scalars(select(AlertRecord)).all() == []


@pytest.fixture
def postgres_database_url(monkeypatch: pytest.MonkeyPatch) -> str:
    database_url = os.getenv("POSTGRES_TEST_DATABASE_URL")
    if not database_url:
        pytest.skip(
            "Set POSTGRES_TEST_DATABASE_URL to run PostgreSQL deployment tests."
        )
    if make_url(database_url).get_backend_name() != "postgresql":
        pytest.fail("POSTGRES_TEST_DATABASE_URL must use a PostgreSQL SQLAlchemy URL.")

    from alembic import command
    from alembic.config import Config

    monkeypatch.setenv("DATABASE_URL", database_url)
    command.upgrade(Config(str(PROJECT_ROOT / "alembic.ini")), "head")
    return database_url


@pytest.fixture
def postgres_model_client(postgres_database_url: str) -> Iterator[TestClient]:
    if not all(
        (bundle / "classifier.joblib").is_file()
        for bundle in (FAMILY_BUNDLE, BINARY_BUNDLE)
    ):
        pytest.skip("Selected local frozen-model bundles are not available.")

    from backend.main import create_app

    app = create_app(_settings(database_url=postgres_database_url))
    with TestClient(app, raise_server_exceptions=False) as client:
        inference = client.app.state.inference_service
        assert inference.is_ready, inference.load_error
        yield client


def test_postgres_migration_api_and_restart_persistence(
    postgres_database_url: str,
) -> None:
    from backend.database.models import (
        AlertHistoryRecord,
        AlertRecord,
        FlowRecord,
        PredictionRecord,
    )
    from backend.main import create_app

    if not all(
        (bundle / "classifier.joblib").is_file()
        for bundle in (FAMILY_BUNDLE, BINARY_BUNDLE)
    ):
        pytest.skip("Selected local frozen-model bundles are not available.")
    if not DDOS_CSV.is_file():
        pytest.skip("The representative local attack CSV is not available.")

    flow_id = f"real-ddos-postgres-{uuid.uuid4().hex}"
    device_id = f"postgres-validation-{uuid.uuid4().hex}"
    source_ip = _test_source_ip()
    settings = _settings(database_url=postgres_database_url)
    app = create_app(settings)

    with TestClient(app) as client:
        payload = _sample_payload(client, DDOS_CSV, flow_id, device_id, source_ip)
        response = client.post("/predict", json=payload)
        assert response.status_code == 200, response.text
        result = response.json()
        assert result["predicted_class"] == "DDoS"
        assert result["is_attack"] is True
        assert result["alert_id"]

        with client.app.state.session_factory() as session:
            assert session.get(FlowRecord, flow_id) is not None
            prediction = session.scalar(
                select(PredictionRecord).where(PredictionRecord.flow_id == flow_id)
            )
            assert prediction is not None
            assert prediction.predicted_class == "DDoS"
            alert = session.get(AlertRecord, result["alert_id"])
            assert alert is not None
            assert alert.occurrence_count == 1
            assert session.scalars(
                select(AlertHistoryRecord).where(
                    AlertHistoryRecord.alert_id == alert.alert_id
                )
            ).all()

    restarted_app = create_app(settings)
    with TestClient(restarted_app) as restarted_client:
        detail = restarted_client.get(f"/alerts/{result['alert_id']}")
        assert detail.status_code == 200, detail.text
        body = detail.json()
        assert body["prediction"]["flow_id"] == flow_id
        assert body["flow"]["features"] == payload["features"]
        assert [item["status"] for item in body["history"]] == ["new"]


def test_postgres_concurrent_same_source_attacks_are_deduplicated(
    postgres_model_client: TestClient,
) -> None:
    from backend.database.models import AlertRecord

    if not DDOS_CSV.is_file():
        pytest.skip("The representative local attack CSV is not available.")

    client = postgres_model_client
    request_count = 8
    unique = uuid.uuid4().hex
    device_id = f"postgres-concurrent-{unique}"
    source_ip = _test_source_ip()

    def send_attack(index: int) -> dict[str, Any]:
        flow_id = f"real-ddos-concurrent-{unique}-{index}"
        payload = _sample_payload(
            client,
            DDOS_CSV,
            flow_id,
            device_id,
            source_ip,
        )
        response = client.post("/predict", json=payload)
        assert response.status_code == 200, response.text
        return response.json()

    with ThreadPoolExecutor(max_workers=request_count) as executor:
        results = list(executor.map(send_attack, range(request_count)))

    alert_ids = {result["alert_id"] for result in results}
    assert len(alert_ids) == 1
    alert_id = alert_ids.pop()
    with client.app.state.session_factory() as session:
        alert = session.get(AlertRecord, alert_id)
        assert alert is not None
        assert alert.occurrence_count == request_count


def test_postgres_prediction_failure_rolls_back_flow_and_prediction(
    postgres_model_client: TestClient,
) -> None:
    from backend.database.models import FlowRecord, PredictionRecord

    client = postgres_model_client
    inference = client.app.state.inference_service
    payload = _payload(
        f"real-ddos-rollback-{uuid.uuid4().hex}",
        {name: 0.0 for name in inference.feature_names},
        schema_version=inference.feature_schema_version,
        device_id=f"postgres-rollback-{uuid.uuid4().hex}",
        source_ip=_test_source_ip(),
    )

    def fail_alert_creation(*_: Any) -> None:
        raise RuntimeError("simulated alert persistence failure")

    client.app.state.alert_manager.process_prediction = fail_alert_creation
    response = client.post("/predict", json=payload)
    assert response.status_code == 500

    with client.app.state.session_factory() as session:
        assert session.get(FlowRecord, payload["flow_id"]) is None
        assert (
            session.scalar(
                select(PredictionRecord).where(
                    PredictionRecord.flow_id == payload["flow_id"]
                )
            )
            is None
        )
