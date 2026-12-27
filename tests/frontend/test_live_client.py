from __future__ import annotations

import json

import pytest
from conftest import free_port, serve, wait_until

from services.live_client import MAX_MESSAGE_BYTES, LinkState, LiveClient
from settings import websocket_url

STAMP = "2026-12-27T10:00:00Z"
ALERT = {"alert_id": "a1", "severity": "high", "attack_family": "DDoS", "status": "new", "created_at": STAMP}


def message(kind: str, data: dict) -> str:
    return json.dumps({"type": kind, "timestamp": STAMP, "data": data})


def test_receives_events_and_reconnects_after_an_outage():
    port = free_port()
    client = LiveClient(websocket_url(f"http://127.0.0.1:{port}"), first_retry_seconds=0.1)
    try:
        with serve(port):
            client.start()
            wait_until(lambda: client.snapshot().predictions and client.snapshot().rates)
            assert client.snapshot().state is LinkState.LIVE
            assert client.snapshot().ignored == 0
        wait_until(lambda: client.snapshot().state is LinkState.RECONNECTING)
        assert client.snapshot().predictions, "earlier events stay available while disconnected"
        with serve(port):
            wait_until(lambda: client.snapshot().state is LinkState.LIVE, timeout=20)
            assert client.snapshot().reconnects == 1
    finally:
        client.stop()
    assert client.snapshot().state is LinkState.STOPPED


@pytest.mark.parametrize(
    "bad",
    [
        "not json",
        "[]",
        "{}",
        message("prediction", {"flow_id": "f1"}),
        message("traffic", {"flows_per_second": "fast"}),
        "x" * (MAX_MESSAGE_BYTES + 1),
    ],
)
def test_malformed_messages_are_counted_and_dropped(bad):
    client = LiveClient("ws://unused")
    client.receive(bad)
    snapshot = client.snapshot()
    assert snapshot.ignored == 1
    assert not (snapshot.predictions or snapshot.rates or snapshot.alerts or snapshot.last_event_at)


def test_unknown_event_types_are_tolerated():
    client = LiveClient("ws://unused")
    client.receive(message("something.new", {"a": 1}))
    assert client.snapshot().ignored == 0


def test_alert_updates_replace_the_earlier_version():
    client = LiveClient("ws://unused")
    client.receive(message("alert.created", ALERT))
    client.receive(message("alert.updated", ALERT | {"status": "resolved"}))
    assert [a.status for a in client.snapshot().alerts] == ["resolved"]
