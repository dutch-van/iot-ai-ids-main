#!/usr/bin/env python3
"""Replay real finite 39-feature CICIoT2023 rows against POST /predict for demo verification."""

from __future__ import annotations

import argparse
import csv
import math
import sys
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path

import httpx

SRC_ROOT = Path(__file__).resolve().parents[1] / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from ml.schema import FEATURE_SCHEMA_VERSION, FEATURES  # noqa: E402

DEFAULT_SCENARIO_FILES = (
    ("Benign_Final", "iot-sensor-01", "10.0.0.11", "TCP"),
    ("DDoS-ICMP_Flood", "iot-camera-02", "10.0.0.22", "ICMP"),
    ("DoS-UDP_Flood", "iot-plug-03", "10.0.0.33", "UDP"),
    ("Mirai-greeth_flood", "iot-thermostat-04", "10.0.0.44", "TCP"),
    ("Recon-PortScan", "iot-hub-05", "10.0.0.55", "TCP"),
)


def _first_finite_row(csv_path: Path) -> dict[str, float] | None:
    with csv_path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            try:
                features = {name: float(row[name]) for name in FEATURES}
            except (KeyError, TypeError, ValueError):
                continue
            if all(math.isfinite(val) for val in features.values()):
                return features
    return None


def _pick_sample(raw_dir: Path, folder_name: str) -> dict[str, float] | None:
    folder = raw_dir / folder_name
    if not folder.is_dir():
        return None
    for csv_path in sorted(folder.glob("*.csv")):
        sample = _first_finite_row(csv_path)
        if sample is not None:
            return sample
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="Replay sample CICIoT2023 rows to the running FastAPI backend.")
    parser.add_argument("--raw-dir", type=Path, default=Path("data/raw"), help="Directory containing CICIoT2023 CSVs.")
    parser.add_argument("--api-url", default="http://127.0.0.1:8000/predict", help="Single-flow predict endpoint URL.")
    parser.add_argument("--delay", type=float, default=0.5, help="Seconds to wait between replayed flows.")
    parser.add_argument("--repeats", type=int, default=1, help="Number of times to replay the scenario set.")
    args = parser.parse_args()

    raw_dir = args.raw_dir.resolve()
    if not raw_dir.is_dir():
        print(f"[ERROR] Raw dataset directory not found: {raw_dir}", file=sys.stderr)
        return 1

    samples: list[tuple[str, str, str, str, dict[str, float]]] = []
    for folder, device_id, src_ip, protocol in DEFAULT_SCENARIO_FILES:
        features = _pick_sample(raw_dir, folder)
        if features is not None:
            samples.append((folder, device_id, src_ip, protocol, features))

    if not samples:
        print(f"[ERROR] No usable CICIoT2023 rows found under {raw_dir}", file=sys.stderr)
        return 1

    with httpx.Client(timeout=20.0) as client:
        for cycle in range(1, args.repeats + 1):
            for folder, device_id, src_ip, protocol, features in samples:
                flow_id = f"replay-{folder.lower()}-{uuid.uuid4().hex[:8]}"
                payload = {
                    "schema_version": FEATURE_SCHEMA_VERSION,
                    "flow_id": flow_id,
                    "timestamp": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
                    "protocol": protocol,
                    "source": {"device_id": device_id, "ip": src_ip, "port": 51000},
                    "destination": {"device_id": "mqtt-broker", "ip": "10.0.0.10", "port": 1883},
                    "packets": max(1, int(round(features.get("Number", 10)))),
                    "bytes": max(0, int(round(features.get("Tot sum", 0)))),
                    "features": features,
                }
                response = client.post(args.api_url, json=payload)
                if response.is_error:
                    print(
                        f"[ERROR] Replay {flow_id} rejected (HTTP {response.status_code}): {response.text[:500]}",
                        file=sys.stderr,
                    )
                    return 1
                result = response.json()
                print(
                    f"[cycle {cycle}] true={folder:<20} pred={str(result.get('predicted_class')):<12} "
                    f"attack={str(result.get('is_attack')):<5} conf={result.get('confidence'):.3f} "
                    f"alert={result.get('alert_id')}"
                )
                if args.delay > 0:
                    time.sleep(args.delay)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
