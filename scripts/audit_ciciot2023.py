"""Chunked audit script for local CICIoT2023 CSV files.

Scans a directory of CSV files (default: data/raw), computes SHA-256 provenance
manifests, checks schema consistency across files, aggregates data-quality
statistics without loading full files into memory, and writes JSON and Markdown
reports.
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

SRC_ROOT = Path(__file__).resolve().parents[1] / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from data_engineering.ingestion import (  # noqa: E402
    FileProvenance,
    build_file_provenance,
    iter_csv_chunks,
    write_manifest,
)
from data_engineering.storage import save_json_report  # noqa: E402
from data_engineering.validation import FeatureSchemaSpec, validate_dataframe  # noqa: E402

LABEL_CANDIDATES = ("label", "Label", "attack_label", "class")


def _detect_label_column(columns: list[str], explicit: str | None) -> str | None:
    if explicit:
        return explicit if explicit in columns else None
    for candidate in LABEL_CANDIDATES:
        if candidate in columns:
            return candidate
    return None


def audit_directory(
    input_dir: Path,
    manifest_path: Path,
    report_path: Path,
    markdown_path: Path | None = None,
    chunk_size: int = 50_000,
    dataset_version: str = "ciciot2023-raw",
    label_column: str | None = None,
) -> dict:
    """Audit all CSV files under input_dir and persist manifest and quality reports."""
    csv_files = sorted(input_dir.rglob("*.csv"))
    if not csv_files:
        raise FileNotFoundError(
            f"No CSV files found under {input_dir}. Place downloaded CICIoT2023 CSV files there first."
        )

    provenance_records: list[FileProvenance] = [build_file_provenance(path) for path in csv_files]
    write_manifest(provenance_records, manifest_path, dataset_version=dataset_version)

    baseline_columns = provenance_records[0].columns
    schema_mismatches = [
        {"file_name": rec.file_name, "columns": rec.columns}
        for rec in provenance_records[1:]
        if rec.columns != baseline_columns
    ]
    resolved_label = _detect_label_column(baseline_columns, label_column)
    feature_columns = tuple(col for col in baseline_columns if col != resolved_label)
    spec = FeatureSchemaSpec(
        schema_version=dataset_version,
        required_numeric_columns=feature_columns,
        label_column=resolved_label,
        allow_extra_columns=True,
    )

    total_rows = 0
    valid_rows = 0
    invalid_rows = 0
    duplicate_rows = 0
    missing_values: Counter[str] = Counter()
    infinite_values: Counter[str] = Counter()
    non_numeric_values: Counter[str] = Counter()
    label_distribution: Counter[str] = Counter()

    for csv_path in csv_files:
        folder_label = csv_path.parent.name if csv_path.parent != input_dir else None
        for chunk in iter_csv_chunks(csv_path, chunk_size=chunk_size, add_source_ids=False):
            result = validate_dataframe(chunk, spec)
            rep = result.report
            total_rows += rep.total_rows
            valid_rows += rep.valid_rows
            invalid_rows += rep.invalid_rows
            duplicate_rows += rep.duplicate_rows
            missing_values.update(rep.missing_values_by_column)
            infinite_values.update(rep.infinite_values_by_column)
            non_numeric_values.update(rep.non_numeric_values_by_column)
            if resolved_label is not None:
                label_distribution.update(rep.label_distribution)
            elif folder_label is not None and rep.valid_rows:
                # Derive class distribution from the parent directory when CSVs omit a label column
                label_distribution[folder_label] += rep.valid_rows

    summary = {
        "dataset_version": dataset_version,
        "input_dir": str(input_dir),
        "file_count": len(csv_files),
        "column_count": len(baseline_columns),
        "label_column": resolved_label,
        "columns": baseline_columns,
        "schema_mismatches": schema_mismatches,
        "total_rows": total_rows,
        "valid_rows": valid_rows,
        "invalid_rows": invalid_rows,
        "duplicate_rows_within_chunks": duplicate_rows,
        "missing_values_by_column": dict(sorted(missing_values.items())),
        "infinite_values_by_column": dict(sorted(infinite_values.items())),
        "non_numeric_values_by_column": dict(sorted(non_numeric_values.items())),
        "label_distribution": dict(sorted(label_distribution.items())),
    }
    save_json_report(summary, report_path)

    if markdown_path is not None:
        lines = [
            "# CICIoT2023 Dataset Audit Summary",
            "",
            f"- **Dataset version:** `{dataset_version}`",
            f"- **Files scanned:** `{len(csv_files)}`",
            f"- **Columns detected:** `{len(baseline_columns)}` (label column: `{resolved_label}`)",
            f"- **Schema mismatches across files:** `{len(schema_mismatches)}`",
            f"- **Total rows:** `{total_rows:,}`",
            f"- **Valid rows:** `{valid_rows:,}`",
            f"- **Invalid rows (NaN / Inf / non-numeric / empty label):** `{invalid_rows:,}`",
            f"- **Duplicate rows (within chunks):** `{duplicate_rows:,}`",
            "",
            "## Label Distribution",
            "",
            "| Label | Count |",
            "| --- | ---: |",
        ]
        for label, count in sorted(label_distribution.items(), key=lambda pair: (-pair[1], pair[0])):
            lines.append(f"| `{label}` | {count:,} |")
        markdown_path.parent.mkdir(parents=True, exist_ok=True)
        markdown_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit local CICIoT2023 CSV files in chunks.")
    parser.add_argument("--input-dir", type=Path, default=Path("data/raw"))
    parser.add_argument("--manifest", type=Path, default=Path("data/manifests/ciciot2023_manifest.json"))
    parser.add_argument("--report", type=Path, default=Path("data/manifests/ciciot2023_quality_report.json"))
    parser.add_argument("--markdown", type=Path, default=Path("docs/data/dataset_profile.md"))
    parser.add_argument("--chunk-size", type=int, default=50_000)
    parser.add_argument("--dataset-version", type=str, default="ciciot2023-raw")
    parser.add_argument("--label-column", type=str, default=None)
    args = parser.parse_args()

    summary = audit_directory(
        input_dir=args.input_dir,
        manifest_path=args.manifest,
        report_path=args.report,
        markdown_path=args.markdown,
        chunk_size=args.chunk_size,
        dataset_version=args.dataset_version,
        label_column=args.label_column,
    )
    print(
        f"Audited {summary['file_count']} files ({summary['total_rows']} rows, "
        f"{summary['valid_rows']} valid, {summary['invalid_rows']} invalid). "
        f"Reports written to {args.manifest} and {args.report}."
    )


if __name__ == "__main__":
    main()
