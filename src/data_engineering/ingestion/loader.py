"""Chunked CSV dataset loader with provenance tracking."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

import pandas as pd

from ..logging_config import get_logger

logger = get_logger(__name__)

DEFAULT_CHUNK_SIZE = 50_000
DEFAULT_ENCODINGS = ("utf-8", "utf-8-sig", "latin-1")
HASH_BUFFER_SIZE = 1024 * 1024


@dataclass(frozen=True)
class FileProvenance:
    """Metadata describing a source dataset file."""

    source_file: str
    file_name: str
    size_bytes: int
    sha256: str
    encoding: str
    columns: list[str]
    ingested_at: str


def compute_sha256(file_path: Path) -> str:
    """Compute SHA-256 digest without loading the entire file into memory."""
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        while chunk := handle.read(HASH_BUFFER_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def detect_encoding(file_path: Path, encodings: tuple[str, ...] = DEFAULT_ENCODINGS) -> str:
    """Pick the first encoding able to decode the file header sample."""
    for encoding in encodings:
        try:
            with file_path.open("r", encoding=encoding) as handle:
                handle.read(4096)
            return encoding
        except UnicodeDecodeError:
            continue
    raise ValueError(f"Could not decode {file_path} using encodings: {encodings}")


def normalize_column_name(name: str) -> str:
    """Strip surrounding whitespace and collapse internal spacing in column names."""
    return " ".join(str(name).strip().split())


def validate_source_file(file_path: Path) -> Path:
    """Ensure the source file exists, is a regular file, and is non-empty."""
    resolved = file_path.resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Source file not found: {resolved}")
    if not resolved.is_file():
        raise ValueError(f"Source path is not a file: {resolved}")
    if resolved.stat().st_size == 0:
        raise ValueError(f"Source file is empty: {resolved}")
    return resolved


def build_file_provenance(
    file_path: Path,
    encoding: str | None = None,
) -> FileProvenance:
    """Collect provenance details and header schema for a source CSV file."""
    resolved = validate_source_file(file_path)
    chosen_encoding = encoding or detect_encoding(resolved)
    header_df = pd.read_csv(resolved, nrows=0, encoding=chosen_encoding)
    columns = [normalize_column_name(col) for col in header_df.columns]
    provenance = FileProvenance(
        source_file=str(resolved),
        file_name=resolved.name,
        size_bytes=resolved.stat().st_size,
        sha256=compute_sha256(resolved),
        encoding=chosen_encoding,
        columns=columns,
        ingested_at=datetime.now(UTC).isoformat(),
    )
    logger.info(
        "Built file provenance",
        extra={"context": {"file_name": provenance.file_name, "column_count": len(columns)}},
    )
    return provenance


def iter_csv_chunks(
    file_path: Path,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    encoding: str | None = None,
    add_source_ids: bool = True,
) -> Iterator[pd.DataFrame]:
    """Stream a CSV file in fixed-size chunks with optional source row identifiers."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer")
    resolved = validate_source_file(file_path)
    chosen_encoding = encoding or detect_encoding(resolved)
    row_offset = 0
    try:
        reader = pd.read_csv(
            resolved,
            chunksize=chunk_size,
            encoding=chosen_encoding,
            low_memory=True,
        )
        for chunk_index, chunk in enumerate(reader):
            chunk.columns = [normalize_column_name(col) for col in chunk.columns]
            if add_source_ids:
                chunk["source_file"] = resolved.name
                chunk["source_row_index"] = range(row_offset, row_offset + len(chunk))
            row_offset += len(chunk)
            logger.debug(
                "Loaded CSV chunk",
                extra={
                    "context": {
                        "file_name": resolved.name,
                        "chunk_index": chunk_index,
                        "rows": len(chunk),
                    }
                },
            )
            yield chunk
    except Exception:
        logger.exception(
            "Failed while reading CSV chunks",
            extra={"context": {"file_name": resolved.name}},
        )
        raise


def write_manifest(
    records: list[FileProvenance],
    manifest_path: Path,
    dataset_version: str,
) -> Path:
    """Persist a deterministic JSON manifest describing ingested source files."""
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "dataset_version": dataset_version,
        "generated_at": datetime.now(UTC).isoformat(),
        "file_count": len(records),
        "files": [asdict(record) for record in sorted(records, key=lambda item: item.file_name)],
    }
    manifest_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    logger.info(
        "Wrote dataset manifest",
        extra={"context": {"manifest_path": str(manifest_path), "file_count": len(records)}},
    )
    return manifest_path
