"""Bounded, loopback-only traffic scenarios for the isolated IoT IDS testbed.

The recon scenario performs a tiny number of TCP connection attempts against a
fixed allowlist on loopback. It sends no application payload and cannot target
non-loopback addresses. It is intended to create harmless recon-like evidence
for packet capture, not to reproduce a full attack or benchmark trace.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import socket
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

LOOPBACK_PROBE_PORTS = (1883, 1884, 8883, 8884)


def run_loopback_recon_probe(
    target: str = "127.0.0.1",
    ports: tuple[int, ...] = LOOPBACK_PROBE_PORTS,
    timeout: float = 0.25,
) -> list[dict[str, Any]]:
    """Probe a small fixed set of local TCP ports, with no payload sent."""
    address = ipaddress.ip_address(target)
    if not address.is_loopback:
        raise ValueError("recon simulation target must be a loopback address")
    if not ports or len(ports) > len(LOOPBACK_PROBE_PORTS):
        raise ValueError("ports must be a non-empty subset of the fixed testbed allowlist")
    if any(port not in LOOPBACK_PROBE_PORTS for port in ports):
        raise ValueError("port is outside the fixed testbed allowlist")
    if timeout <= 0 or timeout > 2:
        raise ValueError("timeout must be greater than 0 and at most 2 seconds")

    observations: list[dict[str, Any]] = []
    for port in ports:
        started_at = datetime.now(UTC)
        try:
            with socket.create_connection((str(address), port), timeout=timeout):
                result = "open"
        except OSError:
            result = "closed_or_filtered"
        observations.append(
            {
                "scenario": "lab_recon_connection_probe",
                "target": str(address),
                "port": port,
                "result": result,
                "timestamp": started_at.isoformat(),
            }
        )
    return observations


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate a bounded loopback-only recon-like traffic scenario.")
    parser.add_argument("--target", default="127.0.0.1", help="Must be 127.0.0.1 or ::1")
    parser.add_argument("--output", type=Path, default=Path("captures/recon-scenario.jsonl"))
    args = parser.parse_args()

    try:
        observations = run_loopback_recon_probe(args.target)
    except ValueError as exc:
        parser.exit(2, f"error: {exc}\n")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8") as handle:
        for item in observations:
            handle.write(json.dumps(item, separators=(",", ":")) + "\n")
    print(json.dumps({"attempts": len(observations), "output": str(args.output)}, indent=2))


if __name__ == "__main__":
    main()
