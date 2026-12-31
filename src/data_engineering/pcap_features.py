"""Candidate CICIoT2023-style packet-window extraction from PCAP/PCAPNG.

This module deliberately calls its output *candidate* features. The public
CICIoT2023 paper describes packet-window extraction but does not fully specify
all implementation details needed to prove bit-for-bit parity with the
released CSVs. Validate this adapter against paired official PCAP/CSV samples
before loading its output into the frozen IDS model.

The parser delegates link/network dissection to TShark and keeps feature
aggregation in pure Python so the exact aggregation rules are inspectable.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import statistics
import subprocess
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Iterable, Iterator, Sequence, TextIO

from ml.schema import FEATURE_SCHEMA_VERSION, FEATURES

TSHARK_FIELDS = (
    "frame.time_epoch",
    "frame.len",
    "eth.type",
    "eth.src",
    "eth.dst",
    "ip.src",
    "ip.dst",
    "ip.proto",
    "ip.ttl",
    "ip.hdr_len",
    "ipv6.src",
    "ipv6.dst",
    "ipv6.nxt",
    "ipv6.hlim",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.hdr_len",
    "tcp.flags.fin",
    "tcp.flags.syn",
    "tcp.flags.reset",
    "tcp.flags.push",
    "tcp.flags.ack",
    "tcp.flags.ece",
    "tcp.flags.cwr",
    "udp.srcport",
    "udp.dstport",
    "arp.src.hw_mac",
    "arp.dst.hw_mac",
    "arp.src.proto_ipv4",
    "arp.dst.proto_ipv4",
    "llc.dsap",
)

PORT_FEATURES: dict[str, set[int]] = {
    "HTTP": {80, 8000, 8008, 8080, 8888},
    "HTTPS": {443, 8443},
    "DNS": {53, 5353},
    "Telnet": {23},
    "SMTP": {25, 465, 587},
    "SSH": {22},
    "IRC": {6665, 6666, 6667, 6668, 6669, 6697},
    "DHCP": {67, 68},
}


@dataclass(frozen=True)
class PacketRecord:
    timestamp: float
    frame_length: int
    source_address: str
    destination_address: str
    source_port: int | None
    destination_port: int | None
    ip_protocol: int
    ttl: int | None
    header_length: int
    transport: str
    tcp_flags: dict[str, int]
    is_arp: bool = False
    is_icmp: bool = False
    is_ip: bool = False
    is_igmp: bool = False
    is_llc: bool = False


@dataclass(frozen=True)
class FlowWindow:
    flow_key: tuple[object, ...]
    canonical_source: tuple[str, int | None]
    canonical_destination: tuple[str, int | None]
    packets: tuple[PacketRecord, ...]
    directions: tuple[int, ...]
    window_index: int


def _as_int(value: str) -> int | None:
    if not value:
        return None
    try:
        return int(value, 0) if value.lower().startswith("0x") else int(value)
    except ValueError:
        return None


def _as_float(value: str) -> float | None:
    if not value:
        return None
    try:
        number = float(value)
    except ValueError:
        return None
    return number if math.isfinite(number) else None


def _first(*values: str) -> str:
    return next((value for value in values if value), "")


def packet_from_tshark_row(row: list[str]) -> PacketRecord | None:
    """Convert one row emitted with ``TSHARK_FIELDS`` into a packet record."""
    if len(row) != len(TSHARK_FIELDS):
        raise ValueError(f"Expected {len(TSHARK_FIELDS)} TShark fields, got {len(row)}")
    fields = dict(zip(TSHARK_FIELDS, row, strict=True))

    timestamp = _as_float(fields["frame.time_epoch"])
    frame_length = _as_int(fields["frame.len"])
    if timestamp is None or frame_length is None or frame_length < 0:
        return None

    src_ip = _first(fields["ip.src"], fields["ipv6.src"], fields["arp.src.proto_ipv4"], fields["arp.src.hw_mac"], fields["eth.src"])
    dst_ip = _first(fields["ip.dst"], fields["ipv6.dst"], fields["arp.dst.proto_ipv4"], fields["arp.dst.hw_mac"], fields["eth.dst"])
    if not src_ip or not dst_ip:
        return None

    protocol_number = _as_int(fields["ip.proto"] or fields["ipv6.nxt"]) or 0
    src_port = _as_int(fields["tcp.srcport"]) if fields["tcp.srcport"] else _as_int(fields["udp.srcport"])
    dst_port = _as_int(fields["tcp.dstport"]) if fields["tcp.dstport"] else _as_int(fields["udp.dstport"])
    if fields["tcp.srcport"] or fields["tcp.dstport"] or protocol_number == 6:
        transport = "TCP"
    elif fields["udp.srcport"] or fields["udp.dstport"] or protocol_number == 17:
        transport = "UDP"
    else:
        transport = "OTHER"

    is_ipv4 = bool(fields["ip.src"] or fields["ip.dst"])
    is_ipv6 = bool(fields["ipv6.src"] or fields["ipv6.dst"])
    is_arp = bool(fields["arp.src.hw_mac"] or fields["arp.dst.hw_mac"] or fields["arp.src.proto_ipv4"] or fields["arp.dst.proto_ipv4"])
    is_icmp = protocol_number in {1, 58}
    if protocol_number in {1, 58}:
        is_icmp = True
    is_igmp = protocol_number == 2
    is_llc = bool(fields["llc.dsap"])

    ip_header_length = _as_int(fields["ip.hdr_len"]) or (40 if is_ipv6 else 0)
    tcp_header_length = _as_int(fields["tcp.hdr_len"]) or 0
    # UDP has a fixed 8-byte header. Ethernet/L2 headers are excluded.
    transport_header_length = tcp_header_length if transport == "TCP" else (8 if transport == "UDP" else 0)

    flag_fields = {
        "fin": "tcp.flags.fin",
        "syn": "tcp.flags.syn",
        "rst": "tcp.flags.reset",
        "psh": "tcp.flags.push",
        "ack": "tcp.flags.ack",
        "ece": "tcp.flags.ece",
        "cwr": "tcp.flags.cwr",
    }
    flags = {name: int(bool(_as_int(fields[field]) or 0)) for name, field in flag_fields.items()}

    ttl = _as_int(fields["ip.ttl"] or fields["ipv6.hlim"])
    return PacketRecord(
        timestamp=timestamp,
        frame_length=frame_length,
        source_address=src_ip,
        destination_address=dst_ip,
        source_port=src_port,
        destination_port=dst_port,
        ip_protocol=protocol_number,
        ttl=ttl,
        header_length=ip_header_length + transport_header_length,
        transport=transport,
        tcp_flags=flags,
        is_arp=is_arp,
        is_icmp=is_icmp,
        is_ip=is_ipv4 or is_ipv6,
        is_igmp=is_igmp,
        is_llc=is_llc,
    )


def _endpoint(address: str, port: int | None) -> tuple[str, int | None]:
    return address, port


def flow_identity(packet: PacketRecord) -> tuple[tuple[object, ...], int, tuple[str, int | None], tuple[str, int | None]]:
    """Return a bidirectional 5-tuple key and deterministic canonical direction."""
    src = _endpoint(packet.source_address, packet.source_port)
    dst = _endpoint(packet.destination_address, packet.destination_port)
    if src <= dst:
        canonical_src, canonical_dst, direction = src, dst, 1
    else:
        canonical_src, canonical_dst, direction = dst, src, -1
    key = (canonical_src, canonical_dst, packet.transport, packet.ip_protocol)
    return key, direction, canonical_src, canonical_dst


def iter_flow_windows(
    packets: Iterable[PacketRecord],
    window_size: int = 10,
    include_partial: bool = False,
) -> Iterator[FlowWindow]:
    """Yield non-overlapping per-conversation packet windows in capture order."""
    if window_size <= 0:
        raise ValueError("window_size must be positive")
    buffers: dict[tuple[object, ...], list[tuple[PacketRecord, int, tuple[str, int | None], tuple[str, int | None]]]] = defaultdict(list)
    counters: Counter[tuple[object, ...]] = Counter()

    for packet in packets:
        key, direction, canonical_src, canonical_dst = flow_identity(packet)
        bucket = buffers[key]
        bucket.append((packet, direction, canonical_src, canonical_dst))
        if len(bucket) == window_size:
            counters[key] += 1
            yield FlowWindow(
                flow_key=key,
                canonical_source=canonical_src,
                canonical_destination=canonical_dst,
                packets=tuple(item[0] for item in bucket),
                directions=tuple(item[1] for item in bucket),
                window_index=counters[key],
            )
            bucket.clear()

    if include_partial:
        for key, bucket in buffers.items():
            if bucket:
                counters[key] += 1
                yield FlowWindow(
                    flow_key=key,
                    canonical_source=bucket[0][2],
                    canonical_destination=bucket[0][3],
                    packets=tuple(item[0] for item in bucket),
                    directions=tuple(item[1] for item in bucket),
                    window_index=counters[key],
                )


def extract_candidate_features(window: FlowWindow) -> dict[str, float]:
    """Compute the documented candidate 39-feature representation.

    Aggregations that are not completely prescribed by the public paper are
    explicit here and must be checked against paired official data before
    the output is treated as compatible with the frozen model.
    """
    packets = window.packets
    if not packets:
        raise ValueError("Cannot extract features from an empty packet window")

    lengths = [float(packet.frame_length) for packet in packets]
    timestamps = [packet.timestamp for packet in packets]
    duration_s = max(timestamps) - min(timestamps)
    safe_duration = max(duration_s, 1e-9)
    ttl_values = [float(packet.ttl) for packet in packets if packet.ttl is not None]
    protocol_counts = Counter(packet.ip_protocol for packet in packets if packet.is_ip)
    protocol_type = float(protocol_counts.most_common(1)[0][0]) if protocol_counts else 0.0

    flags = {
        "fin_flag_number": statistics.fmean(packet.tcp_flags["fin"] for packet in packets),
        "syn_flag_number": statistics.fmean(packet.tcp_flags["syn"] for packet in packets),
        "rst_flag_number": statistics.fmean(packet.tcp_flags["rst"] for packet in packets),
        "psh_flag_number": statistics.fmean(packet.tcp_flags["psh"] for packet in packets),
        "ack_flag_number": statistics.fmean(packet.tcp_flags["ack"] for packet in packets),
        "ece_flag_number": statistics.fmean(packet.tcp_flags["ece"] for packet in packets),
        "cwr_flag_number": statistics.fmean(packet.tcp_flags["cwr"] for packet in packets),
    }
    counts = {
        "ack_count": float(sum(packet.tcp_flags["ack"] for packet in packets)),
        "syn_count": float(sum(packet.tcp_flags["syn"] for packet in packets)),
        "fin_count": float(sum(packet.tcp_flags["fin"] for packet in packets)),
        "rst_count": float(sum(packet.tcp_flags["rst"] for packet in packets)),
    }

    ports = {
        port
        for packet in packets
        for port in (packet.source_port, packet.destination_port)
        if port is not None
    }
    app_flags = {name: float(bool(ports & service_ports)) for name, service_ports in PORT_FEATURES.items()}

    canonical_source_packets = [length for length, direction in zip(lengths, window.directions, strict=True) if direction == 1]
    canonical_destination_packets = [length for length, direction in zip(lengths, window.directions, strict=True) if direction == -1]
    variance_out = statistics.pvariance(canonical_source_packets) if canonical_source_packets else 0.0
    variance_in = statistics.pvariance(canonical_destination_packets) if canonical_destination_packets else 0.0
    variance_ratio = variance_in / variance_out if variance_out > 0 else 0.0

    iats = [right - left for left, right in zip(timestamps, timestamps[1:])]
    mean_iat_microseconds = statistics.fmean(iats) * 1_000_000 if iats else 0.0
    avg_length = statistics.fmean(lengths)

    values = {
        "Header_Length": statistics.fmean(packet.header_length for packet in packets),
        "Protocol Type": protocol_type,
        "Time_To_Live": statistics.fmean(ttl_values) if ttl_values else 0.0,
        "Rate": len(packets) / safe_duration,
        **flags,
        **counts,
        **app_flags,
        "TCP": float(any(packet.transport == "TCP" for packet in packets)),
        "UDP": float(any(packet.transport == "UDP" for packet in packets)),
        "ARP": float(any(packet.is_arp for packet in packets)),
        "ICMP": float(any(packet.is_icmp for packet in packets)),
        "IGMP": float(any(packet.is_igmp for packet in packets)),
        "IPv": float(any(packet.is_ip for packet in packets)),
        "LLC": float(any(packet.is_llc for packet in packets)),
        "Tot sum": float(sum(lengths)),
        "Min": float(min(lengths)),
        "Max": float(max(lengths)),
        "AVG": avg_length,
        "Std": statistics.pstdev(lengths),
        # The paper describes Tot size as packet length; the candidate uses
        # the window-average length, consistent with commonly observed CSVs.
        "Tot size": avg_length,
        "IAT": mean_iat_microseconds,
        "Number": float(len(packets)),
        # The published definition is variance(incoming) / variance(outgoing).
        "Variance": variance_ratio,
    }

    ordered = {name: float(values[name]) for name in FEATURES}
    if not all(math.isfinite(value) for value in ordered.values()):
        raise ValueError("Feature extraction produced non-finite values")
    return ordered


def flow_record(window: FlowWindow, features: dict[str, float]) -> dict[str, object]:
    """Create a FlowRecordInput-compatible record (not an inference approval)."""
    start = window.packets[0].timestamp
    end = window.packets[-1].timestamp
    key_text = repr(window.flow_key)
    unique_material = f"{key_text}|{window.window_index}|{start:.9f}|{end:.9f}"
    flow_id = hashlib.sha256(unique_material.encode("utf-8")).hexdigest()[:32]
    # Backend source/destination metadata follows the first observed packet;
    # the feature-side direction statistic uses the stable canonical flow order.
    first_packet = window.packets[0]
    src_addr, src_port = first_packet.source_address, first_packet.source_port
    dst_addr, dst_port = first_packet.destination_address, first_packet.destination_port
    if any(packet.is_arp for packet in window.packets):
        protocol = "ARP"
    elif any(packet.is_icmp for packet in window.packets):
        protocol = "ICMP"
    else:
        protocol = next((packet.transport for packet in window.packets if packet.transport != "OTHER"), "OTHER")
    return {
        "schema_version": FEATURE_SCHEMA_VERSION,
        "flow_id": flow_id,
        "timestamp": datetime.fromtimestamp(end, UTC).isoformat(),
        "protocol": protocol,
        "source": {"ip": src_addr, "port": src_port},
        "destination": {"ip": dst_addr, "port": dst_port},
        "packets": len(window.packets),
        "bytes": sum(packet.frame_length for packet in window.packets),
        "features": features,
    }


def iter_tshark_packets(
    pcap_path: Path,
    tshark_binary: str | Path | Sequence[str] = "tshark",
) -> Iterator[PacketRecord]:
    """Stream packet records from a PCAP/PCAPNG file using TShark fields."""
    command_prefix = (
        [str(tshark_binary)]
        if isinstance(tshark_binary, (str, Path))
        else [str(part) for part in tshark_binary]
    )
    if not command_prefix or not command_prefix[0]:
        raise ValueError("TShark command must not be empty")
    command = [
        *command_prefix,
        "-n",
        "-r",
        str(pcap_path),
        "-T",
        "fields",
        "-E",
        "separator=/t",
        "-E",
        "quote=d",
        "-E",
        "occurrence=f",
    ]
    for field in TSHARK_FIELDS:
        command.extend(("-e", field))
    try:
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace")
    except FileNotFoundError as exc:
        raise RuntimeError(f"TShark executable not found: {tshark_binary!r}") from exc

    assert process.stdout is not None
    try:
        reader = csv.reader(process.stdout, delimiter="\t", quotechar='"')
        for row in reader:
            packet = packet_from_tshark_row(row)
            if packet is not None:
                yield packet
    finally:
        process.stdout.close()
    stderr = process.stderr.read() if process.stderr else ""
    return_code = process.wait()
    if return_code != 0:
        raise RuntimeError(f"TShark failed with exit code {return_code}: {stderr.strip()}")


def extract_pcap(
    pcap_path: Path,
    output_csv: Path,
    output_jsonl: Path | None = None,
    *,
    window_size: int = 10,
    include_partial: bool = False,
    tshark_binary: str | Path | Sequence[str] = "tshark",
) -> dict[str, int | str | bool]:
    """Extract candidate feature rows and optional API-shaped JSONL records."""
    pcap_path = pcap_path.resolve()
    if not pcap_path.is_file():
        raise FileNotFoundError(pcap_path)
    if window_size <= 0:
        raise ValueError("window_size must be positive")
    output_csv.parent.mkdir(parents=True, exist_ok=True)
    if output_jsonl is not None:
        output_jsonl.parent.mkdir(parents=True, exist_ok=True)

    windows_seen = 0
    packets_seen = 0
    # Count packets as they are streamed from TShark, without buffering the PCAP.
    def counted_packets() -> Iterator[PacketRecord]:
        nonlocal packets_seen
        for packet in iter_tshark_packets(pcap_path, tshark_binary=tshark_binary):
            packets_seen += 1
            yield packet

    columns = [
        "flow_id", "timestamp", "protocol", "source_ip", "source_port", "destination_ip",
        "destination_port", "packets", "bytes", *FEATURES,
    ]
    json_handle: TextIO | None = output_jsonl.open("w", encoding="utf-8") if output_jsonl else None
    try:
        with output_csv.open("w", newline="", encoding="utf-8") as csv_handle:
            writer = csv.DictWriter(csv_handle, fieldnames=columns)
            writer.writeheader()
            for window in iter_flow_windows(counted_packets(), window_size=window_size, include_partial=include_partial):
                features = extract_candidate_features(window)
                record = flow_record(window, features)
                src = record["source"]
                dst = record["destination"]
                csv_row = {
                    "flow_id": record["flow_id"],
                    "timestamp": record["timestamp"],
                    "protocol": record["protocol"],
                    "source_ip": src["ip"],
                    "source_port": src["port"],
                    "destination_ip": dst["ip"],
                    "destination_port": dst["port"],
                    "packets": record["packets"],
                    "bytes": record["bytes"],
                    **features,
                }
                writer.writerow(csv_row)
                if json_handle is not None:
                    json_handle.write(json.dumps(record, separators=(",", ":")) + "\n")
                windows_seen += 1
    finally:
        if json_handle is not None:
            json_handle.close()

    return {
        "pcap": str(pcap_path),
        "packets_seen": packets_seen,
        "windows_emitted": windows_seen,
        "window_size": window_size,
        "include_partial": include_partial,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_count": len(FEATURES),
        "compatibility_status": "UNVERIFIED_CANDIDATE",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract candidate 39-feature packet windows from a PCAP/PCAPNG using TShark.")
    parser.add_argument("pcap", type=Path)
    parser.add_argument("--csv", type=Path, required=True, help="Output CSV containing metadata and 39 features")
    parser.add_argument("--jsonl", type=Path, help="Optional FlowRecordInput-compatible JSONL output")
    parser.add_argument("--window-size", type=int, default=10, help="Fixed packets per bidirectional conversation window")
    parser.add_argument("--include-partial", action="store_true", help="Emit each conversation's final incomplete window")
    parser.add_argument("--tshark", default="tshark", help="TShark executable")
    args = parser.parse_args()
    try:
        summary = extract_pcap(
            args.pcap,
            args.csv,
            args.jsonl,
            window_size=args.window_size,
            include_partial=args.include_partial,
            tshark_binary=args.tshark,
        )
    except (FileNotFoundError, RuntimeError, ValueError) as exc:
        parser.exit(2, f"error: {exc}\n")
    print(json.dumps(summary, indent=2))
    print("WARNING: candidate features are not verified against the frozen model's training representation.", file=sys.stderr)


if __name__ == "__main__":
    main()
