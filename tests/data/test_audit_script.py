"""Unit tests for the chunked CICIoT2023 audit script."""

from __future__ import annotations

import json
import sys
from pathlib import Path

SCRIPTS_ROOT = Path(__file__).resolve().parents[2] / "scripts"
if str(SCRIPTS_ROOT) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_ROOT))


def test_audit_directory_generates_manifest_and_reports(tmp_path: Path) -> None:
    from audit_ciciot2023 import audit_directory

    raw_dir = tmp_path / "raw"
    raw_dir.mkdir()
    (raw_dir / "part1.csv").write_text(
        "f1,f2,label\n1.0,2.0,BenignTraffic\n3.0,4.0,DDoS-ICMP_Flood\n",
        encoding="utf-8",
    )
    (raw_dir / "part2.csv").write_text(
        "f1,f2,label\n5.0,inf,DoS-UDP_Flood\n7.0,8.0,BenignTraffic\n",
        encoding="utf-8",
    )

    manifest_path = tmp_path / "manifests" / "manifest.json"
    report_path = tmp_path / "manifests" / "report.json"
    markdown_path = tmp_path / "docs" / "dataset_profile.md"

    summary = audit_directory(
        input_dir=raw_dir,
        manifest_path=manifest_path,
        report_path=report_path,
        markdown_path=markdown_path,
        chunk_size=1,
        dataset_version="test-ciciot",
    )

    assert summary["file_count"] == 2
    assert summary["total_rows"] == 4
    assert summary["valid_rows"] == 3
    assert summary["invalid_rows"] == 1
    assert summary["schema_mismatches"] == []
    assert summary["label_distribution"] == {
        "BenignTraffic": 2,
        "DDoS-ICMP_Flood": 1,
    }

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["file_count"] == 2
    assert report_path.is_file()
    assert "CICIoT2023 Dataset Audit Summary" in markdown_path.read_text(encoding="utf-8")
