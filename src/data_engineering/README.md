# Data Engineering (`src/data_engineering/`)

Reusable modules for reproducible dataset ingestion, schema validation, quality reporting, and leakage-safe group splitting.

- `ingestion/loader.py`: Chunked CSV streaming, SHA-256 provenance hashing, encoding detection, header normalization, and JSON manifest generation.
- `validation/validator.py`: Required column checks, numeric coercion checks, NaN/Inf detection, malformed-record separation, duplicate detection, and label distribution summaries.
- `storage/cleaning.py`: Deterministic cleaning rules and SHA-256 group-based train/val/test split assignment.
