from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from deployment.testbed.simulator import create_telemetry_message


def test_simulated_telemetry_is_small_and_deterministic() -> None:
    timestamp = datetime(2026, 12, 29, tzinfo=timezone.utc)

    first = create_telemetry_message("simulated-device-01", 3, timestamp)
    second = create_telemetry_message("simulated-device-01", 3, timestamp)
    encoded = json.dumps(first).encode("utf-8")

    assert first == second
    assert first["status"] == "ok"
    assert first["sequence"] == 3
    assert first["temperature_c"] == 21.3
    assert first["humidity_pct"] == 46.5
    assert len(encoded) < 1024


def test_simulator_rejects_negative_sequence() -> None:
    with pytest.raises(ValueError, match="non-negative"):
        create_telemetry_message("simulated-device-01", -1)


def test_simulator_message_has_expected_values() -> None:
    message = create_telemetry_message(
        "simulated-device-01",
        3,
        datetime(2026, 12, 29, tzinfo=timezone.utc),
    )
    assert message["temperature_c"] == 21.3
    assert message["humidity_pct"] == 46.5
