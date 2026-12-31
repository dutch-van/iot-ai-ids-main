#!/usr/bin/env python3
"""Capture traffic with TShark, extract the 39 CICIoT2023 candidate features, and POST to FastAPI.

Reuses the repository's TShark-backed extractor (data_engineering.pcap_features)
so emitted JSON records match FlowRecordInput without external dependencies.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx

SRC_ROOT = Path(__file__).resolve().parents[2]
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from data_engineering.pcap_features import extract_pcap  # noqa: E402

WINDOWS_DEFAULT_TSHARK = Path(r"C:\Program Files\Wireshark\tshark.exe")


def resolve_tshark_binary(explicit: str | None = None) -> str:
    """Locate tshark in PATH or the standard Windows Wireshark install directory."""
    if explicit:
        found = shutil.which(explicit)
        if found:
            return found
        candidate = Path(explicit)
        if candidate.is_file():
            return str(candidate)
        raise RuntimeError(f"Configured tshark executable not found: {explicit}")

    in_path = shutil.which("tshark")
    if in_path:
        return in_path
    if WINDOWS_DEFAULT_TSHARK.is_file():
        return str(WINDOWS_DEFAULT_TSHARK)
    raise RuntimeError(
        "Required executable 'tshark' was not found in PATH or C:\\Program Files\\Wireshark\\tshark.exe."
    )


def capture_pcap(
    tshark_binary: str,
    interface: str,
    duration: int,
    output_pcap: Path,
    capture_filter: str | None = None,
) -> None:
    """Capture network packets for a fixed duration into a PCAP file."""
    if duration < 1:
        raise ValueError("Capture duration must be at least one second.")

    cmd = [
        tshark_binary,
        "-q",
        "-i",
        interface,
        "-a",
        f"duration:{duration}",
        "-F",
        "pcap",
        "-w",
        str(output_pcap.resolve()),
    ]
    if capture_filter:
        cmd[2:2] = ["-f", capture_filter]

    print("[+] Starting capture:", " ".join(cmd))
    subprocess.run(cmd, check=True)

    if not output_pcap.exists() or output_pcap.stat().st_size <= 24:
        raise RuntimeError("The capture file is empty. Check the interface, permissions, and capture filter.")
    print(f"[+] PCAP saved: {output_pcap} ({output_pcap.stat().st_size} bytes)")


def load_jsonl_records(jsonl_path: Path) -> list[dict[str, Any]]:
    """Load FlowRecordInput JSON objects written by extract_pcap."""
    records: list[dict[str, Any]] = []
    with jsonl_path.open("r", encoding="utf-8") as handle:
        for line in handle:
            stripped = line.strip()
            if stripped:
                records.append(json.loads(stripped))
    return records


def send_records(
    records: list[dict[str, Any]],
    api_url: str,
    token: str | None = None,
    timeout: float = 20.0,
    batch: bool = False,
) -> int:
    """POST extracted flow records to /predict or /predict/batch."""
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    accepted = 0
    with httpx.Client(timeout=timeout) as client:
        if batch:
            response = client.post(api_url, json={"flows": records}, headers=headers)
            if response.is_error:
                raise RuntimeError(
                    f"Backend rejected batch (HTTP {response.status_code}): {response.text[:1000]}"
                )
            body = response.json()
            accepted = int(body.get("count", len(records)))
            print(f"[+] Batch accepted: {accepted} flow(s)")
            return accepted

        for index, record in enumerate(records, start=1):
            response = client.post(api_url, json=record, headers=headers)
            if response.is_error:
                raise RuntimeError(
                    f"Backend rejected flow {index} (HTTP {response.status_code}): {response.text[:1000]}"
                )
            accepted += 1
            result = response.json()
            print(
                f"[+] Flow {index}/{len(records)}: "
                f"class={result.get('predicted_class')} "
                f"attack={result.get('is_attack')} "
                f"confidence={result.get('confidence')} "
                f"alert_id={result.get('alert_id')}"
            )
    return accepted


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Capture a PCAP with TShark, extract 39 CICIoT2023 candidate features, and send to FastAPI."
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("-i", "--interface", help="Capture interface, e.g. eth0, wlan0, or a tshark index.")
    source.add_argument("--pcap", type=Path, help="Use an existing PCAP/PCAPNG file instead of live capture.")
    parser.add_argument("-d", "--duration", type=int, default=60, help="Capture duration in seconds (default: 60).")
    parser.add_argument("--capture-filter", default=None, help="Optional BPF capture filter.")
    parser.add_argument("--window-size", type=int, default=10, help="Packets per conversation window (default: 10).")
    parser.add_argument("--include-partial", action="store_true", help="Emit trailing incomplete windows.")
    parser.add_argument("--output-dir", type=Path, default=Path("./captures"), help="Output directory.")
    parser.add_argument("--api-url", default="http://127.0.0.1:8000/predict", help="Target API URL.")
    parser.add_argument("--batch", action="store_true", help="POST all records together to /predict/batch.")
    parser.add_argument("--token", default=os.getenv("IDS_OPERATOR_TOKEN"), help="Optional Bearer token.")
    parser.add_argument("--timeout", type=float, default=20.0, help="HTTP timeout in seconds.")
    parser.add_argument("--tshark", default=None, help="Explicit path to tshark binary.")
    parser.add_argument("--dry-run", action="store_true", help="Write CSV/JSONL without posting to the API.")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    tshark_binary = resolve_tshark_binary(args.tshark)

    output_dir = args.output_dir.expanduser().resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    if args.pcap:
        pcap_path = args.pcap.expanduser().resolve()
    else:
        pcap_path = output_dir / f"capture_{stamp}.pcap"
        capture_pcap(tshark_binary, args.interface, args.duration, pcap_path, args.capture_filter)

    csv_path = output_dir / f"features_{stamp}.csv"
    jsonl_path = output_dir / f"flows_{stamp}.jsonl"
    summary = extract_pcap(
        pcap_path=pcap_path,
        output_csv=csv_path,
        output_jsonl=jsonl_path,
        window_size=args.window_size,
        include_partial=args.include_partial,
        tshark_binary=tshark_binary,
    )
    print(f"[+] Extraction summary: {json.dumps(summary)}")

    records = load_jsonl_records(jsonl_path)
    if not records:
        print("[!] No complete conversation windows were extracted.")
        return 0

    if args.dry_run:
        print(f"[+] --dry-run enabled; {len(records)} FlowRecordInput record(s) written to {jsonl_path}.")
        return 0

    print(
        "[!] Sending candidate live-extracted records. Note: the backend blocks live inference unless "
        "LIVE_FEATURE_COMPATIBILITY_APPROVED=true."
    )
    send_records(records, args.api_url, token=args.token, timeout=args.timeout, batch=args.batch)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError, httpx.HTTPError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
