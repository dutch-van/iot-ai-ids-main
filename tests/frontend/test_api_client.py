from __future__ import annotations

import time

import httpx
import pytest
from conftest import OPERATOR_KEY

from services import api_client
from services.api_client import ApiClient, ApiError
from services.schemas import Alert
from settings import Settings, websocket_url


def client_for(handler, **options) -> ApiClient:
    return ApiClient("http://backend", transport=httpx.MockTransport(handler), **options)


def test_reads_every_endpoint(backend):
    client = ApiClient(backend)
    assert client.health().data_source == "mock"
    assert client.model_info().benchmark.confusion_matrix.labels[0] == "Benign"
    metrics = client.metrics("1h")
    assert metrics.total_flows == metrics.benign_flows + metrics.malicious_flows
    assert len(client.traffic_summary("6h").timeline) > 10
    page = client.alerts(limit=5)
    assert len(page.items) == 5 < page.total
    assert client.alert(page.items[0].alert_id).explanation.contributions


def test_filters_and_sorting_reach_the_backend(backend):
    client = ApiClient(backend)
    critical = client.alerts(severity=("critical",), sort="-confidence", limit=50).items
    assert critical and {a.severity for a in critical} == {"critical"}
    assert [a.confidence for a in critical] == sorted((a.confidence for a in critical), reverse=True)
    assert client.alerts(search="no-such-device").total == 0


def test_status_change_needs_an_accepted_operator_key(backend):
    client = ApiClient(backend, token="service-token")
    alert_id = client.alerts(status=("new",), limit=1).items[0].alert_id
    with pytest.raises(ApiError) as refusal:
        client.update_alert(alert_id, "resolved", "wrong-key")
    assert refusal.value.status == 401
    assert client.alert(alert_id).status == "new"

    changed = client.update_alert(alert_id, "acknowledged", OPERATOR_KEY, "Looking into it")
    assert changed.status == "acknowledged"
    assert changed.history[-1].note == "Looking into it"


@pytest.mark.parametrize("status", [400, 401, 403, 404, 422, 429, 500, 503])
def test_error_messages_never_repeat_the_response_body(status):
    client = client_for(lambda _: httpx.Response(status, text="Traceback: password=hunter2"))
    with pytest.raises(ApiError) as failure:
        client.health()
    assert failure.value.status == status
    assert "hunter2" not in failure.value.message + failure.value.hint


@pytest.mark.parametrize("body", ["not json", "[]", '{"total_flows": "many"}'])
def test_answers_outside_the_contract_are_reported(body):
    client = client_for(lambda _: httpx.Response(200, text=body))
    with pytest.raises(ApiError, match="does not match the API contract"):
        client.metrics("1h")


def test_refused_connection_fails_fast_then_retries(monkeypatch):
    calls = []

    def handler(request):
        calls.append(request.url.path)
        raise httpx.ConnectError("refused")

    client = client_for(handler)
    for _ in range(5):
        with pytest.raises(ApiError, match="not reachable"):
            client.health()
    assert len(calls) == 1
    later = time.monotonic() + api_client.OFFLINE_PAUSE_SECONDS + 1
    monkeypatch.setattr(api_client.time, "monotonic", lambda: later)
    with pytest.raises(ApiError):
        client.health()
    assert len(calls) == 2


def test_alert_ids_cannot_change_the_request_path():
    seen = []

    def handler(request):
        seen.append(request.url.raw_path)
        return httpx.Response(404)

    with pytest.raises(ApiError):
        client_for(handler).alert("../model/info?x=1")
    assert seen == [b"/alerts/..%2Fmodel%2Finfo%3Fx%3D1"]


def test_accepts_field_names_from_both_contract_documents():
    textbook = {
        "alert_id": "a1",
        "severity": "high",
        "attack_family": "DDoS",
        "status": "new",
        "created_at": "2026-12-26T10:30:01Z",
    }
    contracts_md = {
        "alert_id": "a1",
        "severity": "high",
        "attack_class": "DDoS",
        "status": "new",
        "timestamp": "2026-12-26T10:30:01Z",
        "source_ip": "10.0.0.5",
    }
    first, second = Alert.model_validate(textbook), Alert.model_validate(contracts_md)
    assert first.attack_family == second.attack_family == "DDoS"
    assert first.created_at == second.created_at
    assert second.source == "10.0.0.5"


def test_token_is_hidden_and_websocket_address_is_derived():
    settings = Settings("http://x", "ws://x", 5, api_token="s3cret")
    assert "s3cret" not in repr(settings)
    assert websocket_url("https://ids.lab/api/v1") == "wss://ids.lab/api/v1/ws/live"
    assert websocket_url("http://127.0.0.1:8000") == "ws://127.0.0.1:8000/ws/live"
