"""Schema validation, malformed-record detection, and data-quality reporting."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

import numpy as np
import pandas as pd

from ..logging_config import get_logger

logger = get_logger(__name__)


@dataclass(frozen=True)
class FeatureSchemaSpec:
    """Contract describing expected columns and constraints for a tabular dataset."""

    schema_version: str
    required_numeric_columns: tuple[str, ...]
    label_column: str | None = None
    allow_extra_columns: bool = True


@dataclass
class DataQualityReport:
    """Aggregated quality metrics produced by validating a dataframe chunk."""

    schema_version: str
    total_rows: int = 0
    valid_rows: int = 0
    invalid_rows: int = 0
    duplicate_rows: int = 0
    missing_columns: list[str] = field(default_factory=list)
    extra_columns: list[str] = field(default_factory=list)
    missing_values_by_column: dict[str, int] = field(default_factory=dict)
    infinite_values_by_column: dict[str, int] = field(default_factory=dict)
    non_numeric_values_by_column: dict[str, int] = field(default_factory=dict)
    label_distribution: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the quality report into a JSON-compatible dictionary."""
        return asdict(self)


@dataclass
class ValidationResult:
    """Output of validating a dataframe against a feature schema."""

    valid_df: pd.DataFrame
    invalid_df: pd.DataFrame
    report: DataQualityReport


def _check_columns(
    df: pd.DataFrame,
    spec: FeatureSchemaSpec,
) -> tuple[list[str], list[str]]:
    expected = set(spec.required_numeric_columns)
    if spec.label_column:
        expected.add(spec.label_column)
    present = set(df.columns)
    missing = sorted(expected - present)
    extra = sorted(present - expected)
    return missing, extra


def validate_dataframe(
    df: pd.DataFrame,
    spec: FeatureSchemaSpec,
) -> ValidationResult:
    """Validate column presence, numeric coercibility, NaN/Inf values, and duplicates."""
    report = DataQualityReport(schema_version=spec.schema_version, total_rows=len(df))
    missing_cols, extra_cols = _check_columns(df, spec)
    report.missing_columns = missing_cols
    report.extra_columns = extra_cols

    if missing_cols:
        report.invalid_rows = len(df)
        logger.warning(
            "Validation failed due to missing columns",
            extra={"context": {"missing_columns": missing_cols}},
        )
        return ValidationResult(valid_df=df.iloc[0:0].copy(), invalid_df=df.copy(), report=report)

    if extra_cols and not spec.allow_extra_columns:
        report.invalid_rows = len(df)
        logger.warning(
            "Validation failed due to unexpected extra columns",
            extra={"context": {"extra_columns": extra_cols}},
        )
        return ValidationResult(valid_df=df.iloc[0:0].copy(), invalid_df=df.copy(), report=report)

    working = df.copy()
    invalid_mask = pd.Series(False, index=working.index)

    for col in spec.required_numeric_columns:
        raw_series = working[col]
        coerced = pd.to_numeric(raw_series, errors="coerce")
        non_numeric_mask = raw_series.notna() & coerced.isna()
        nan_mask = coerced.isna()
        inf_mask = np.isinf(coerced.fillna(0.0))

        non_numeric_count = int(non_numeric_mask.sum())
        missing_count = int((nan_mask & ~non_numeric_mask).sum())
        inf_count = int(inf_mask.sum())

        if non_numeric_count:
            report.non_numeric_values_by_column[col] = non_numeric_count
        if missing_count:
            report.missing_values_by_column[col] = missing_count
        if inf_count:
            report.infinite_values_by_column[col] = inf_count

        working[col] = coerced
        invalid_mask = invalid_mask | nan_mask | inf_mask

    if spec.label_column:
        label_missing = working[spec.label_column].isna() | (
            working[spec.label_column].astype(str).str.strip() == ""
        )
        label_missing_count = int(label_missing.sum())
        if label_missing_count:
            report.missing_values_by_column[spec.label_column] = label_missing_count
        invalid_mask = invalid_mask | label_missing

    subset_cols = list(spec.required_numeric_columns)
    if spec.label_column:
        subset_cols.append(spec.label_column)
    report.duplicate_rows = int(working.duplicated(subset=subset_cols).sum())

    valid_df = working.loc[~invalid_mask].copy()
    invalid_df = df.loc[invalid_mask].copy()
    report.valid_rows = len(valid_df)
    report.invalid_rows = len(invalid_df)

    if spec.label_column and not valid_df.empty:
        counts = valid_df[spec.label_column].astype(str).value_counts().sort_index()
        report.label_distribution = {str(k): int(v) for k, v in counts.items()}

    logger.info(
        "Completed dataframe validation",
        extra={
            "context": {
                "schema_version": spec.schema_version,
                "total_rows": report.total_rows,
                "valid_rows": report.valid_rows,
                "invalid_rows": report.invalid_rows,
                "duplicate_rows": report.duplicate_rows,
            }
        },
    )
    return ValidationResult(valid_df=valid_df, invalid_df=invalid_df, report=report)
