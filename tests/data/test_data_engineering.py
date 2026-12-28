"""Unit tests for data engineering ingestion, validation, and cleaning modules."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd
import pytest

SRC_ROOT = Path(__file__).resolve().parents[2] / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))


def test_iter_csv_chunks_preserves_source_ids_and_normalizes_headers(tmp_path: Path) -> None:
    from data_engineering.ingestion import iter_csv_chunks

    csv_file = tmp_path / "sample.csv"
    csv_file.write_text(
        "  Flow  Duration , Packet Rate , label \n10.0,5.0,Benign\n20.0,8.0,DDoS\n30.0,1.0,Benign\n",
        encoding="utf-8",
    )

    chunks = list(iter_csv_chunks(csv_file, chunk_size=2))
    assert len(chunks) == 2
    assert list(chunks[0].columns) == [
        "Flow Duration",
        "Packet Rate",
        "label",
        "source_file",
        "source_row_index",
    ]
    assert chunks[0]["source_row_index"].tolist() == [0, 1]
    assert chunks[1]["source_row_index"].tolist() == [2]
    assert chunks[0]["source_file"].unique().tolist() == ["sample.csv"]


def test_build_file_provenance_and_manifest(tmp_path: Path) -> None:
    from data_engineering.ingestion import build_file_provenance, write_manifest

    csv_file = tmp_path / "capture_01.csv"
    csv_file.write_text("f1,f2,label\n1.0,2.0,Benign\n", encoding="utf-8")

    prov = build_file_provenance(csv_file)
    assert prov.file_name == "capture_01.csv"
    assert len(prov.sha256) == 64
    assert prov.columns == ["f1", "f2", "label"]

    manifest_path = tmp_path / "manifests" / "manifest.json"
    write_manifest([prov], manifest_path, dataset_version="v1.0")
    loaded = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert loaded["dataset_version"] == "v1.0"
    assert loaded["file_count"] == 1
    assert loaded["files"][0]["sha256"] == prov.sha256


def test_validate_dataframe_flags_nan_inf_non_numeric_and_duplicates() -> None:
    from data_engineering.validation import FeatureSchemaSpec, validate_dataframe

    spec = FeatureSchemaSpec(
        schema_version="1.0",
        required_numeric_columns=("f1", "f2"),
        label_column="label",
    )
    df = pd.DataFrame(
        {
            "f1": [1.0, 1.0, None, float("inf"), "bad"],
            "f2": [2.0, 2.0, 3.0, 4.0, 5.0],
            "label": ["Benign", "Benign", "DDoS", "DoS", "Benign"],
        }
    )

    result = validate_dataframe(df, spec)
    assert result.report.total_rows == 5
    assert result.report.valid_rows == 2
    assert result.report.invalid_rows == 3
    assert result.report.duplicate_rows == 1
    assert result.report.missing_values_by_column == {"f1": 1}
    assert result.report.infinite_values_by_column == {"f1": 1}
    assert result.report.non_numeric_values_by_column == {"f1": 1}
    assert result.report.label_distribution == {"Benign": 2}


def test_validate_dataframe_rejects_missing_required_columns() -> None:
    from data_engineering.validation import FeatureSchemaSpec, validate_dataframe

    spec = FeatureSchemaSpec(
        schema_version="1.0",
        required_numeric_columns=("f1", "f2"),
        label_column="label",
    )
    df = pd.DataFrame({"f1": [1.0], "label": ["Benign"]})

    result = validate_dataframe(df, spec)
    assert result.valid_df.empty
    assert result.report.missing_columns == ["f2"]


def test_clean_dataframe_and_group_splits_are_deterministic() -> None:
    from data_engineering.storage import assign_group_splits, clean_dataframe

    df = pd.DataFrame(
        {
            "f2": [2.0, 2.0, float("inf"), 4.0],
            "f1": [1.0, 1.0, 3.0, 5.0],
            "label": ["Benign ", "Benign", "DDoS", "DoS"],
            "capture_id": ["cap_a", "cap_a", "cap_b", "cap_c"],
        }
    )
    cleaned = clean_dataframe(df, numeric_columns=("f1", "f2"), label_column="label")
    assert len(cleaned) == 2
    assert list(cleaned.columns[:3]) == ["f1", "f2", "label"]
    assert cleaned["label"].tolist() == ["Benign", "DoS"]

    splits_first = assign_group_splits(cleaned, group_column="capture_id", seed=7)
    splits_second = assign_group_splits(cleaned, group_column="capture_id", seed=7)
    assert splits_first.tolist() == splits_second.tolist()
    assert set(splits_first.tolist()).issubset({"train", "val", "test"})


def test_assign_group_splits_validates_ratios() -> None:
    from data_engineering.storage import assign_group_splits

    df = pd.DataFrame({"capture_id": ["a"]})
    with pytest.raises(ValueError, match="sum to 1.0"):
        assign_group_splits(df, group_column="capture_id", train_ratio=0.5, val_ratio=0.2, test_ratio=0.2)
