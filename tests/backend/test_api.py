"""End-to-end API tests covering all endpoints, auth, errors, and frontend schema compatibility."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi.testclient import TestClient

from frontend.services.schemas import AlertDetail as FrontendAlertDetail
from frontend.services.schemas import AlertPage as FrontendAlertPage
from frontend.services.schemas import Health as FrontendHealth
from frontend.services.schemas import LiveEvent as FrontendLiveEvent
from frontend.services.schemas import Metrics as FrontendMetrics
from frontend.services.schemas import ModelInfo as FrontendModelInfo
from frontend.services.schemas import Prediction as FrontendPrediction
from frontend.services.schemas import TrafficSummary as FrontendTrafficSummary


def _flow_payload(
    flow_id: str,
    flow_duration: float,
    packet_rate: float,
    device_id: str = "iot-sensor-01",
    packets: int = 50,
    schema_version: str = "1.0",
) -> dict:
    return {
        "schema_version": schema_version,
        "flow_id": flow_id,
        "timestamp": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "protocol": "TCP",
        "source": {"device_id": device_id, "ip": "10.0.0.5", "port": 51234},
        "destination": {"device_id": "mqtt-broker", "ip": "10.0.0.10", "port": 1883},
        "packets": packets,
        "bytes": packets * 128,
        "features": {
            "flow_duration": flow_duration,
            "packet_rate": packet_rate,
        },
    }


def test_health_and_model_info_when_unconfigured(unconfigured_client: TestClient) -> None:
    health_resp = unconfigured_client.get("/health")
    assert health_resp.status_code == 200
    body = health_resp.json()
    FrontendHealth.model_validate(body)
    model_component = next(c for c in body["components"] if c["name"] == "Detection model")
    assert model_component["status"] == "not_configured"

    pred_resp = unconfigured_client.post("/predict", json=_flow_payload("f-missing-model", 1.0, 2.0))
    assert pred_resp.status_code == 503


def test_predict_persists_alerts_deduplicates_and_matches_frontend_schemas(client: TestClient) -> None:
    health = client.get("/health")
    assert health.status_code == 200
    FrontendHealth.model_validate(health.json())

    info = client.get("/model/info")
    assert info.status_code == 200
    FrontendModelInfo.model_validate(info.json())
    assert info.json()["model_version"] == "test-1.0"

    benign_resp = client.post("/predict", json=_flow_payload("flow-benign-1", 1.0, 2.0))
    assert benign_resp.status_code == 200
    benign_data = benign_resp.json()
    FrontendPrediction.model_validate(benign_data)
    assert benign_data["is_attack"] is False
    assert benign_data["alert_id"] is None

    # Duplicate flow_id is rejected
    dup_resp = client.post("/predict", json=_flow_payload("flow-benign-1", 1.0, 2.0))
    assert dup_resp.status_code == 409

    # Schema mismatch is rejected
    bad_schema = client.post(
        "/predict",
        json=_flow_payload("flow-bad-schema", 1.0, 2.0, schema_version="9.9"),
    )
    assert bad_schema.status_code == 422

    # First attack creates a new alert
    attack_1 = client.post("/predict", json=_flow_payload("flow-atk-1", 120.0, 240.0, packets=1500))
    assert attack_1.status_code == 200
    atk_1_data = attack_1.json()
    assert atk_1_data["is_attack"] is True
    assert atk_1_data["alert_id"] is not None

    # Second attack from same device within dedup window groups into the same alert
    attack_2 = client.post("/predict", json=_flow_payload("flow-atk-2", 115.0, 220.0, packets=1200))
    assert attack_2.status_code == 200
    assert attack_2.json()["alert_id"] == atk_1_data["alert_id"]

    alert_page = client.get("/alerts", params={"severity": "critical", "search": "iot-sensor-01"})
    assert alert_page.status_code == 200
    page_body = alert_page.json()
    FrontendAlertPage.model_validate(page_body)
    assert page_body["total"] == 1
    assert page_body["items"][0]["occurrence_count"] == 2

    alert_id = atk_1_data["alert_id"]
    detail = client.get(f"/alerts/{alert_id}")
    assert detail.status_code == 200
    FrontendAlertDetail.model_validate(detail.json())
    assert len(detail.json()["history"]) == 1

    # Auth enforcement on PATCH /alerts/{id}
    assert client.patch(f"/alerts/{alert_id}", json={"status": "acknowledged"}).status_code == 401
    assert (
        client.patch(
            f"/alerts/{alert_id}",
            json={"status": "acknowledged"},
            headers={"Authorization": "Bearer wrong-token"},
        ).status_code
        == 403
    )

    updated = client.patch(
        f"/alerts/{alert_id}",
        json={"status": "acknowledged", "note": "Investigating burst"},
        headers={"Authorization": "Bearer test-secret-token"},
    )
    assert updated.status_code == 200
    assert updated.json()["status"] == "acknowledged"
    assert len(updated.json()["history"]) == 2

    metrics_resp = client.get("/metrics", params={"window": "1h"})
    assert metrics_resp.status_code == 200
    FrontendMetrics.model_validate(metrics_resp.json())
    assert metrics_resp.json()["total_flows"] == 3
    assert metrics_resp.json()["malicious_flows"] == 2

    traffic_resp = client.get("/traffic/summary", params={"window": "1h"})
    assert traffic_resp.status_code == 200
    FrontendTrafficSummary.model_validate(traffic_resp.json())


def test_predict_batch_and_size_limit(client: TestClient) -> None:
    ok_resp = client.post(
        "/predict/batch",
        json={
            "flows": [
                _flow_payload("batch-1", 1.0, 2.0),
                _flow_payload("batch-2", 110.0, 220.0, device_id="iot-sensor-02"),
            ]
        },
    )
    assert ok_resp.status_code == 200
    assert ok_resp.json()["count"] == 2

    too_big = client.post(
        "/predict/batch",
        json={
            "flows": [
                _flow_payload("b-1", 1.0, 2.0),
                _flow_payload("b-2", 1.0, 2.0),
                _flow_payload("b-3", 1.0, 2.0),
                _flow_payload("b-4", 1.0, 2.0),
            ]
        },
    )
    assert too_big.status_code == 413


def test_live_inference_requires_compatibility_approval(client: TestClient) -> None:
    client.app.state.settings.data_source = "live"

    health = client.get("/health")
    model_component = next(c for c in health.json()["components"] if c["name"] == "Detection model")
    assert model_component["status"] == "blocked"

    blocked = client.post("/predict", json=_flow_payload("live-blocked", 120.0, 240.0))
    assert blocked.status_code == 503
    assert "feature compatibility" in blocked.json()["detail"]

    client.app.state.settings.live_feature_compatibility_approved = True
    allowed = client.post("/predict", json=_flow_payload("live-approved", 120.0, 240.0))
    assert allowed.status_code == 200


def test_websocket_live_stream_hello_and_prediction(client: TestClient) -> None:
    with client.websocket_connect("/ws/live") as socket:
        hello = socket.receive_json()
        FrontendLiveEvent.model_validate(hello)
        assert hello["type"] == "hello"
        assert hello["data"]["model_ready"] is True

        resp = client.post("/predict", json=_flow_payload("ws-flow-1", 130.0, 260.0, device_id="iot-ws"))
        assert resp.status_code == 200

        pred_event = socket.receive_json()
        FrontendLiveEvent.model_validate(pred_event)
        assert pred_event["type"] == "prediction"

        alert_event = socket.receive_json()
        FrontendLiveEvent.model_validate(alert_event)
        assert alert_event["type"] == "alert.created"


def test_unknown_alert_and_invalid_sort_return_errors(client: TestClient) -> None:
    assert client.get("/alerts/does-not-exist").status_code == 404
    assert client.get("/alerts", params={"sort": "invalid_field"}).status_code == 422
