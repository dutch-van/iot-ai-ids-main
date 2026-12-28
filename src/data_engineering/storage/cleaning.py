"""Reproducible dataframe cleaning and leakage-safe group splitting."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from ..logging_config import get_logger

logger = get_logger(__name__)


def clean_dataframe(
    df: pd.DataFrame,
    numeric_columns: tuple[str, ...],
    label_column: str | None = None,
    drop_duplicates: bool = True,
    replace_inf_with_nan: bool = True,
    drop_na: bool = True,
) -> pd.DataFrame:
    """Apply deterministic cleaning rules and preserve column order."""
    cleaned = df.copy()
    for col in numeric_columns:
        cleaned[col] = pd.to_numeric(cleaned[col], errors="coerce")
        if replace_inf_with_nan:
            cleaned[col] = cleaned[col].replace([np.inf, -np.inf], np.nan)

    required_cols = list(numeric_columns)
    if label_column:
        required_cols.append(label_column)
        cleaned[label_column] = cleaned[label_column].astype(str).str.strip()

    if drop_na:
        cleaned = cleaned.dropna(subset=required_cols)

    if drop_duplicates:
        cleaned = cleaned.drop_duplicates(subset=required_cols, keep="first")

    ordered_cols = list(numeric_columns)
    if label_column and label_column not in ordered_cols:
        ordered_cols.append(label_column)
    metadata_cols = [col for col in cleaned.columns if col not in ordered_cols]
    result = cleaned[ordered_cols + metadata_cols].reset_index(drop=True)
    logger.info(
        "Cleaned dataframe",
        extra={"context": {"input_rows": len(df), "output_rows": len(result)}},
    )
    return result


def assign_group_splits(
    df: pd.DataFrame,
    group_column: str,
    train_ratio: float = 0.70,
    val_ratio: float = 0.15,
    test_ratio: float = 0.15,
    seed: int = 42,
) -> pd.Series:
    """Assign each group deterministically to train, val, or test to prevent leakage."""
    if group_column not in df.columns:
        raise ValueError(f"Group column not found: {group_column}")
    total_ratio = train_ratio + val_ratio + test_ratio
    if not np.isclose(total_ratio, 1.0, atol=1e-6):
        raise ValueError(f"Split ratios must sum to 1.0, got {total_ratio}")
    if min(train_ratio, val_ratio, test_ratio) < 0:
        raise ValueError("Split ratios must be non-negative")

    def _bucket(group_value: Any) -> str:
        key = f"{seed}:{group_value}".encode()
        score = int.from_bytes(hashlib.sha256(key).digest()[:8], "big") / float(2**64)
        if score < train_ratio:
            return "train"
        if score < train_ratio + val_ratio:
            return "val"
        return "test"

    return df[group_column].map(_bucket)


def save_json_report(data: dict[str, Any], output_path: Path) -> Path:
    """Write a JSON quality or split summary report to disk."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
    return output_path
