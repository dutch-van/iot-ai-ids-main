"""Unit tests for the integrated TShark capture-and-send script."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

SRC_ROOT = Path(__file__).resolve().parents[2] / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))


def test_load_jsonl_records_skips_blank_lines(tmp_path: Path) -> None:
    from network.flow_extraction.capture_and_send import load_jsonl_records

    jsonl_path = tmp_path / "flows.jsonl"
    jsonl_path.write_text(
        json.dumps({"flow_id": "f1"}) + "\n\n" + json.dumps({"flow_id": "f2"}) + "\n",
        encoding="utf-8",
    )

    records = load_jsonl_records(jsonl_path)
    assert [item["flow_id"] for item in records] == ["f1", "f2"]


def test_resolve_tshark_binary_accepts_explicit_file(tmp_path: Path) -> None:
    from network.flow_extraction.capture_and_send import resolve_tshark_binary

    fake_bin = tmp_path / "tshark.exe"
    fake_bin.write_text("", encoding="utf-8")

    assert resolve_tshark_binary(str(fake_bin)) == str(fake_bin)


def test_resolve_tshark_binary_rejects_missing_explicit_file(tmp_path: Path) -> None:
    from network.flow_extraction.capture_and_send import resolve_tshark_binary

    with pytest.raises(RuntimeError, match="not found"):
        resolve_tshark_binary(str(tmp_path / "missing-tshark.exe"))
