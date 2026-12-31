"""Train a CICIoT2023 IDS model and export the FastAPI artifact bundle."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SRC_ROOT = Path(__file__).resolve().parents[1] / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from ml.training import MODEL_NAMES, train_and_export  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=Path("data/raw"))
    parser.add_argument("--artifact-dir", type=Path, default=Path("models/artifacts"))
    parser.add_argument("--task", choices=("binary", "family", "fine"), default="family")
    parser.add_argument("--model", choices=MODEL_NAMES, default="random_forest")
    parser.add_argument("--max-rows-per-class", type=int, default=25_000)
    parser.add_argument("--chunk-size", type=int, default=50_000)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    result = train_and_export(
        data_dir=args.data_dir,
        artifact_dir=args.artifact_dir,
        task=args.task,
        model_name=args.model,
        max_rows_per_class=args.max_rows_per_class,
        chunk_size=args.chunk_size,
        seed=args.seed,
    )
    print(json.dumps({
        "model_version": result["metadata"]["model_version"],
        "classification_type": result["metadata"]["classification_type"],
        "classes": result["metadata"]["classes"],
        "train_rows": result["metadata"]["training_rows"],
        "validation": result["validation"],
        "test": result["test"],
        "artifact_dir": str(args.artifact_dir),
    }, indent=2))


if __name__ == "__main__":
    main()
