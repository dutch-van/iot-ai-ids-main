"""Leakage-aware, bounded-memory ingestion for CICIoT2023 CSV files."""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from .schema import FEATURES, family_for_label, target_label

SPLITS = ("train", "val", "test")


@dataclass(frozen=True)
class SourceFile:
    path: Path
    raw_label: str
    target: str


class ReservoirSampler:
    """Uniform reservoir sample with O(capacity) memory and aligned group labels."""

    def __init__(self, capacity: int, feature_count: int, seed: int) -> None:
        if capacity <= 0:
            raise ValueError("capacity must be a positive integer")
        self.capacity = capacity
        self.values = np.empty((0, feature_count), dtype=np.float32)
        self.sample_groups = np.empty((0,), dtype=object)
        self.seen = 0
        self.rng = np.random.default_rng(seed)

    def add(self, batch: np.ndarray, sample_group: str = "") -> None:
        """Add rows while retaining a uniform sample and aligned group labels."""
        if batch.ndim != 2 or batch.shape[1] != self.values.shape[1]:
            raise ValueError("batch must be a 2D array with the configured feature count")
        if batch.shape[0] == 0:
            return

        offset = 0
        if self.seen < self.capacity:
            fill_count = min(self.capacity - self.seen, len(batch))
            self.values = np.concatenate((self.values, batch[:fill_count]), axis=0)
            self.sample_groups = np.concatenate(
                (self.sample_groups, np.full(fill_count, sample_group, dtype=object))
            )
            self.seen += fill_count
            offset = fill_count

        remaining = batch[offset:]
        if len(remaining):
            # Algorithm R: for the kth item, choose uniformly from [0, k].
            population_sizes = np.arange(
                self.seen + 1,
                self.seen + len(remaining) + 1,
                dtype=np.int64,
            )
            slots = np.floor(self.rng.random(len(remaining)) * population_sizes).astype(np.int64)
            accepted_offsets = np.flatnonzero(slots < self.capacity)
            if accepted_offsets.size:
                accepted_slots = slots[accepted_offsets]
                # If a slot is selected multiple times in this batch, keep its last replacement.
                reverse_last = np.unique(accepted_slots[::-1], return_index=True)[1]
                final_offsets = accepted_offsets[::-1][reverse_last]
                selected_slots = slots[final_offsets]
                self.values[selected_slots] = remaining[final_offsets]
                self.sample_groups[selected_slots] = sample_group
            self.seen += len(remaining)


def discover_source_files(data_dir: Path, task: str) -> list[SourceFile]:
    """Discover CSVs and derive labels from their parent-folder names."""
    if not data_dir.exists():
        raise FileNotFoundError(f"Dataset directory does not exist: {data_dir}")
    paths = sorted(path for path in data_dir.rglob("*.csv") if path.is_file())
    if not paths:
        raise FileNotFoundError(
            f"No CSV files found under {data_dir}. Expected data/raw/<class-folder>/*.csv."
        )

    sources: list[SourceFile] = []
    for path in paths:
        raw_label = path.parent.name
        target = target_label(raw_label, task)
        sources.append(SourceFile(path=path, raw_label=raw_label, target=target))
    return sources


def _stable_seed(seed: int, value: str) -> int:
    digest = hashlib.sha256(f"{seed}:{value}".encode("utf-8")).digest()
    return int.from_bytes(digest[:4], "big")


def _split_group_for_source(source: SourceFile) -> str:
    """Choose a leakage-control group before any binary label collapsing.

    Binary targets collapse all attack families into ``Attack``. Splitting on
    that target alone can leave whole families out of validation or test. Use
    the original attack family as the split group, while retaining ``Attack``
    as the label delivered to the binary classifier.
    """
    if source.target == "Attack":
        return family_for_label(source.raw_label)
    return source.target


def assign_file_splits(sources: list[SourceFile], seed: int = 42) -> dict[Path, str]:
    """Split whole source files within each original family/class.

    For binary tasks, attack files are grouped by their original family before
    labels are collapsed to ``Attack``. A group represented by one source file
    is kept in training only; two files go to train/test; three or more are
    distributed across train/validation/test. No source CSV is divided between
    partitions, avoiding row-level leakage.
    """
    grouped: dict[str, list[SourceFile]] = defaultdict(list)
    for source in sources:
        grouped[_split_group_for_source(source)].append(source)

    assignments: dict[Path, str] = {}
    for group, group_sources in sorted(grouped.items()):
        shuffled = list(group_sources)
        rng = np.random.default_rng(_stable_seed(seed, group))
        order = rng.permutation(len(shuffled))
        shuffled = [shuffled[int(index)] for index in order]
        count = len(shuffled)

        if count <= 2:
            train_count, val_count = 1, 0
        else:
            train_count = max(1, int(round(count * 0.70)))
            val_count = max(1, int(round(count * 0.15)))
            if train_count + val_count >= count:
                train_count, val_count = count - 2, 1

        for index, source in enumerate(shuffled):
            if index < train_count:
                split = "train"
            elif index < train_count + val_count:
                split = "val"
            else:
                split = "test"
            assignments[source.path] = split

    return assignments


def _seed_for_sampler(seed: int, split: str, target: str) -> int:
    return _stable_seed(seed, f"{split}:{target}")


def collect_sampled_splits(
    data_dir: Path,
    task: str,
    max_rows_per_class: int = 25_000,
    chunk_size: int = 50_000,
    seed: int = 42,
) -> tuple[dict[str, tuple[np.ndarray, np.ndarray]], dict[str, Any]]:
    """Read files in chunks and produce capped, class-balanced split samples."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer")
    sources = discover_source_files(data_dir, task)
    file_splits = assign_file_splits(sources, seed=seed)

    samplers: dict[tuple[str, str], ReservoirSampler] = {}
    raw_rows: dict[str, int] = defaultdict(int)
    invalid_rows: dict[str, int] = defaultdict(int)
    file_counts: dict[str, dict[str, int]] = {split: defaultdict(int) for split in SPLITS}
    family_file_counts: dict[str, dict[str, int]] = {
        split: defaultdict(int) for split in SPLITS
    }
    family_raw_rows: dict[str, dict[str, int]] = {
        split: defaultdict(int) for split in SPLITS
    }
    family_valid_rows: dict[str, dict[str, int]] = {
        split: defaultdict(int) for split in SPLITS
    }
    family_invalid_rows: dict[str, dict[str, int]] = {
        split: defaultdict(int) for split in SPLITS
    }

    for source in sources:
        split = file_splits[source.path]
        family = family_for_label(source.raw_label)
        file_counts[split][source.target] += 1
        family_file_counts[split][family] += 1
        sampler_key = (split, source.target)
        if sampler_key not in samplers:
            samplers[sampler_key] = ReservoirSampler(
                capacity=max_rows_per_class,
                feature_count=len(FEATURES),
                seed=_seed_for_sampler(seed, split, source.target),
            )
        sampler = samplers[sampler_key]

        reader = pd.read_csv(source.path, chunksize=chunk_size, low_memory=True)
        for chunk in reader:
            chunk.columns = [" ".join(str(col).strip().split()) for col in chunk.columns]
            present = set(chunk.columns)
            expected = set(FEATURES)
            missing = sorted(expected - present)
            extra = sorted(present - expected)
            if missing or extra:
                raise ValueError(
                    f"Feature schema mismatch in {source.path}: missing={missing}, extra={extra}. "
                    "The benchmark pipeline expects the audited 39-feature CICIoT2023 window schema."
                )

            row_count = len(chunk)
            raw_rows[split] += row_count
            family_raw_rows[split][family] += row_count
            numeric = chunk.loc[:, list(FEATURES)].apply(pd.to_numeric, errors="coerce")
            values = numeric.to_numpy(dtype=np.float64, copy=False)
            valid_mask = np.isfinite(values).all(axis=1)
            invalid_count = int((~valid_mask).sum())
            invalid_rows[split] += invalid_count
            family_invalid_rows[split][family] += invalid_count
            valid_count = int(valid_mask.sum())
            family_valid_rows[split][family] += valid_count
            if valid_count:
                sampler.add(
                    values[valid_mask].astype(np.float32, copy=False),
                    sample_group=family,
                )

    datasets: dict[str, tuple[np.ndarray, np.ndarray]] = {}
    sampled_by_split: dict[str, dict[str, int]] = {split: {} for split in SPLITS}
    sampled_by_family: dict[str, dict[str, int]] = {split: {} for split in SPLITS}
    for split in SPLITS:
        x_parts: list[np.ndarray] = []
        y_parts: list[np.ndarray] = []
        for (sampler_split, target), sampler in sorted(samplers.items()):
            if sampler_split != split or len(sampler.values) == 0:
                continue
            x_parts.append(sampler.values)
            y_parts.append(np.full(len(sampler.values), target, dtype=object))
            sampled_by_split[split][target] = (
                sampled_by_split[split].get(target, 0) + len(sampler.values)
            )
            unique_groups, group_counts = np.unique(sampler.sample_groups, return_counts=True)
            for group, count in zip(unique_groups.tolist(), group_counts.tolist()):
                sampled_by_family[split][str(group)] = (
                    sampled_by_family[split].get(str(group), 0) + int(count)
                )

        if x_parts:
            x = np.concatenate(x_parts, axis=0)
            y = np.concatenate(y_parts, axis=0)
            rng = np.random.default_rng(_stable_seed(seed, f"shuffle:{split}"))
            order = rng.permutation(len(y))
            datasets[split] = (x[order], y[order])
        else:
            datasets[split] = (
                np.empty((0, len(FEATURES)), dtype=np.float32),
                np.empty((0,), dtype=object),
            )

    split_grouping = (
        "attack_family_then_binary_target"
        if any(source.target == "Attack" for source in sources)
        else "target_class"
    )
    split_summary = {
        "source_file_count": len(sources),
        "file_counts_by_split_and_class": {
            split: dict(sorted(counts.items())) for split, counts in file_counts.items()
        },
        "file_counts_by_split_and_family": {
            split: dict(sorted(counts.items())) for split, counts in family_file_counts.items()
        },
        "raw_rows_by_split": dict(raw_rows),
        "raw_rows_by_split_and_family": {
            split: dict(sorted(counts.items())) for split, counts in family_raw_rows.items()
        },
        "valid_rows_by_split_and_family": {
            split: dict(sorted(counts.items())) for split, counts in family_valid_rows.items()
        },
        "invalid_rows_by_split": dict(invalid_rows),
        "invalid_rows_by_split_and_family": {
            split: dict(sorted(counts.items())) for split, counts in family_invalid_rows.items()
        },
        "sampled_rows_by_split_and_class": sampled_by_split,
        "sampled_rows_by_split_and_family": sampled_by_family,
        "max_rows_per_class_per_split": max_rows_per_class,
        "chunk_size": chunk_size,
        "split_unit": "source_csv_file",
        "split_grouping": split_grouping,
        "split_seed": seed,
        "single_file_classes_are_train_only": sorted(
            target for target, files in _files_by_target(sources).items() if len(files) == 1
        ),
        "single_file_families_are_train_only": sorted(
            family for family, files in _files_by_family(sources).items() if len(files) == 1
        ),
    }
    return datasets, split_summary


def _files_by_target(sources: list[SourceFile]) -> dict[str, list[SourceFile]]:
    grouped: dict[str, list[SourceFile]] = defaultdict(list)
    for source in sources:
        grouped[source.target].append(source)
    return grouped


def _files_by_family(sources: list[SourceFile]) -> dict[str, list[SourceFile]]:
    grouped: dict[str, list[SourceFile]] = defaultdict(list)
    for source in sources:
        grouped[family_for_label(source.raw_label)].append(source)
    return grouped


def write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
