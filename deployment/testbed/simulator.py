"""Deterministic IoT telemetry simulator and bounded MQTT traffic generator.

The simulator emits synthetic application telemetry only. It does not perform
network scanning, exploitation, spoofing, or traffic against external hosts.
"""

from __future__ import annotations

import argparse
import json
import logging
import time
from datetime import UTC, datetime
from typing import Any

LOGGER = logging.getLogger("iot_testbed.simulator")


def create_telemetry_message(
    device_id: str,
    sequence: int,
    timestamp: datetime | None = None,
) -> dict[str, Any]:
    """Create a small, deterministic device telemetry message."""
    if not device_id or len(device_id) > 128:
        raise ValueError("device_id must contain 1 to 128 characters")
    if sequence < 0:
        raise ValueError("sequence must be non-negative")

    timestamp = timestamp or datetime.now(UTC)
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=UTC)

    return {
        "device_id": device_id,
        "sequence": sequence,
        "timestamp": timestamp.astimezone(UTC).isoformat(),
        "status": "ok",
        "temperature_c": round(20.1 + (sequence * 0.4), 1),
        "humidity_pct": round(48.0 - (sequence * 0.5), 1),
    }


def publish_telemetry(
    *,
    host: str,
    port: int,
    device_id: str,
    count: int,
    interval: float,
    profile: str = "normal",
    topic_prefix: str = "lab",
) -> int:
    """Publish bounded synthetic MQTT telemetry to the configured broker."""
    if count <= 0:
        raise ValueError("count must be positive")
    if interval < 0:
        raise ValueError("interval must be non-negative")
    if profile not in {"normal", "burst"}:
        raise ValueError("profile must be 'normal' or 'burst'")

    try:
        import paho.mqtt.client as mqtt
    except ImportError as exc:
        raise RuntimeError(
            "MQTT publishing requires paho-mqtt; install deployment/testbed/requirements.txt"
        ) from exc

    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=f"ids-{device_id}")
    client.connect(host, port, keepalive=30)
    client.loop_start()
    published = 0
    try:
        topic = f"{topic_prefix}/{device_id}/telemetry"
        for sequence in range(count):
            message = create_telemetry_message(device_id, sequence)
            result = client.publish(topic, json.dumps(message, separators=(",", ":")), qos=0)
            result.wait_for_publish(timeout=5)
            if result.rc != mqtt.MQTT_ERR_SUCCESS:
                raise RuntimeError(f"MQTT publish failed with status {result.rc}")
            published += 1
            # The burst profile is deliberately bounded and remains inside the lab.
            pause = interval if profile == "normal" else min(interval, 0.02)
            if sequence + 1 < count and pause:
                time.sleep(pause)
    finally:
        client.loop_stop()
        client.disconnect()
    return published


def main() -> None:
    parser = argparse.ArgumentParser(description="Publish synthetic IoT telemetry to a lab MQTT broker.")
    parser.add_argument("--host", default="127.0.0.1", help="MQTT broker host (default: loopback)")
    parser.add_argument("--port", type=int, default=1883)
    parser.add_argument("--device-id", default="simulated-device-01")
    parser.add_argument("--count", type=int, default=100)
    parser.add_argument("--interval", type=float, default=0.25, help="Seconds between messages")
    parser.add_argument("--profile", choices=("normal", "burst"), default="normal")
    parser.add_argument("--topic-prefix", default="lab")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    total = publish_telemetry(
        host=args.host,
        port=args.port,
        device_id=args.device_id,
        count=args.count,
        interval=args.interval,
        profile=args.profile,
        topic_prefix=args.topic_prefix,
    )
    LOGGER.info("Published %d messages for %s (%s profile)", total, args.device_id, args.profile)


if __name__ == "__main__":
    main()
