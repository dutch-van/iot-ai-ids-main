from __future__ import annotations

import sys
from pathlib import Path

import pytest

SRC_ROOT = Path(__file__).resolve().parents[2] / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from data_engineering.pcap_features import (  # noqa: E402
    PacketRecord,
    TSHARK_FIELDS,
    packet_from_tshark_row,
    extract_candidate_features,
    flow_record,
    iter_flow_windows,
)
from ml.schema import FEATURES  # noqa: E402


def make_packets(count: int = 10) -> list[PacketRecord]:
    packets = []
    for index in range(count):
        forward = index % 2 == 0
        packets.append(
            PacketRecord(
                timestamp=1000.0 + index * 0.01,
                frame_length=100 + index,
                source_address="10.10.0.2" if forward else "10.10.0.3",
                destination_address="10.10.0.3" if forward else "10.10.0.2",
                source_port=1883 if forward else 41000,
                destination_port=41000 if forward else 1883,
                ip_protocol=6,
                ttl=64,
                header_length=52,
                transport="TCP",
                tcp_flags={
                    "fin": 0,
                    "syn": int(index == 0),
                    "rst": 0,
                    "psh": int(index > 0),
                    "ack": int(index > 0),
                    "ece": 0,
                    "cwr": 0,
                },
                is_ip=True,
            )
        )
    return packets


def test_reverse_directions_share_one_bidirectional_window() -> None:
    packets = make_packets()
    windows = list(iter_flow_windows(packets, window_size=10))
    assert len(windows) == 1
    assert len(windows[0].packets) == 10
    assert windows[0].directions == (1, -1) * 5


def test_candidate_features_use_exact_frozen_39_feature_order() -> None:
    window = list(iter_flow_windows(make_packets(), window_size=10))[0]
    features = extract_candidate_features(window)

    assert list(features) == list(FEATURES)
    assert len(features) == 39
    assert features["Protocol Type"] == 6.0
    assert features["Time_To_Live"] == 64.0
    assert features["Number"] == 10.0
    assert features["Tot sum"] == 1045.0
    assert features["Min"] == 100.0
    assert features["Max"] == 109.0
    assert features["AVG"] == pytest.approx(104.5)
    assert features["IAT"] == pytest.approx(10_000.0)
    assert features["TCP"] == 1.0
    assert features["HTTP"] == 0.0


def test_final_partial_window_is_dropped_by_default_and_optional() -> None:
    packets = make_packets(12)
    assert len(list(iter_flow_windows(packets, window_size=10))) == 1
    assert len(list(iter_flow_windows(packets, window_size=10, include_partial=True))) == 2


def test_flow_record_matches_backend_input_shape() -> None:
    window = list(iter_flow_windows(make_packets(), window_size=10))[0]
    record = flow_record(window, extract_candidate_features(window))
    assert record["schema_version"] == "1.0"
    assert isinstance(record["flow_id"], str) and len(record["flow_id"]) == 32
    assert record["protocol"] == "TCP"
    assert set(record["source"]) == {"ip", "port"}
    assert set(record["destination"]) == {"ip", "port"}
    assert len(record["features"]) == 39


def test_empty_window_is_rejected() -> None:
    with pytest.raises(ValueError, match="empty"):
        extract_candidate_features(
            type("EmptyWindow", (), {"packets": (), "directions": (), "flow_key": (), "window_index": 0})()
        )


def test_tshark_packet_parser_extracts_basic_ipv4_tcp_metadata() -> None:
    values = {name: "" for name in TSHARK_FIELDS}
    values.update(
        {
            "frame.time_epoch": "1000.125",
            "frame.len": "100",
            "eth.type": "0x0800",
            "eth.src": "02:00:00:00:00:02",
            "eth.dst": "02:00:00:00:00:03",
            "ip.src": "10.10.0.2",
            "ip.dst": "10.10.0.3",
            "ip.proto": "6",
            "ip.ttl": "64",
            "ip.hdr_len": "20",
            "tcp.srcport": "1883",
            "tcp.dstport": "41000",
            "tcp.hdr_len": "32",
            "tcp.flags.syn": "1",
        }
    )
    packet = packet_from_tshark_row([values[name] for name in TSHARK_FIELDS])

    assert packet is not None
    assert packet.source_address == "10.10.0.2"
    assert packet.destination_address == "10.10.0.3"
    assert packet.transport == "TCP"
    assert packet.header_length == 52
    assert packet.ttl == 64
    assert packet.tcp_flags["syn"] == 1


def test_emitted_json_shape_validates_against_backend_schema() -> None:
    from backend.schemas.flow import FlowRecordInput

    window = list(iter_flow_windows(make_packets(), window_size=10))[0]
    record = flow_record(window, extract_candidate_features(window))
    validated = FlowRecordInput.model_validate(record)
    assert validated.flow_id == record["flow_id"]
    assert len(validated.features) == 39


def test_tshark_stream_to_csv_and_jsonl_with_stub_binary(tmp_path: Path) -> None:
    import csv
    import json
    import sys

    from data_engineering.pcap_features import TSHARK_FIELDS, extract_pcap

    capture = tmp_path / "sample.pcapng"
    capture.write_bytes(b"test-placeholder")
    fake_tshark = tmp_path / "fake-tshark"
    fake_tshark.write_text(
        "import csv, sys\n"
        f"fields = {TSHARK_FIELDS!r}\n"
        "writer = csv.writer(sys.stdout, delimiter='\\t', lineterminator='\\n', quoting=csv.QUOTE_ALL)\n"
        "for index in range(10):\n"
        "    row = {name: '' for name in fields}\n"
        "    forward = index % 2 == 0\n"
        "    row.update({\n"
        "        'frame.time_epoch': str(1000 + index * 0.01),\n"
        "        'frame.len': str(100 + index),\n"
        "        'eth.type': '0x0800',\n"
        "        'ip.src': '10.0.0.2' if forward else '10.0.0.3',\n"
        "        'ip.dst': '10.0.0.3' if forward else '10.0.0.2',\n"
        "        'ip.proto': '6', 'ip.ttl': '64', 'ip.hdr_len': '20',\n"
        "        'tcp.srcport': '1883' if forward else '41000',\n"
        "        'tcp.dstport': '41000' if forward else '1883',\n"
        "        'tcp.hdr_len': '32', 'tcp.flags.syn': '1' if index == 0 else '0',\n"
        "    })\n"
        "    writer.writerow([row[name] for name in fields])\n",
        encoding="utf-8",
    )

    csv_path = tmp_path / "out.csv"
    jsonl_path = tmp_path / "out.jsonl"
    summary = extract_pcap(
        capture,
        csv_path,
        jsonl_path,
        tshark_binary=[sys.executable, str(fake_tshark)],
    )

    with csv_path.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    records = [json.loads(line) for line in jsonl_path.read_text(encoding="utf-8").splitlines()]

    assert summary["packets_seen"] == 10
    assert summary["windows_emitted"] == 1
    assert summary["compatibility_status"] == "UNVERIFIED_CANDIDATE"
    assert len(rows) == 1
    assert len(records) == 1
    assert len(records[0]["features"]) == 39
    assert records[0]["packets"] == 10
