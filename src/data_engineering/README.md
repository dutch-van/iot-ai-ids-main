# Data Engineering (`src/data_engineering/`)

Reusable modules for reproducible dataset ingestion, schema validation, quality reporting, and leakage-safe group splitting.

- `ingestion/loader.py`: Chunked CSV streaming, SHA-256 provenance hashing, encoding detection, header normalization, and JSON manifest generation.
- `validation/validator.py`: Required column checks, numeric coercion checks, NaN/Inf detection, malformed-record separation, duplicate detection, and label distribution summaries.
- `storage/cleaning.py`: Deterministic cleaning rules and SHA-256 group-based train/val/test split assignment.
- `pcap_features.py`: TShark-backed candidate PCAP/PCAPNG feature extraction. Its output is explicitly unverified and must not be sent to frozen-model inference until the compatibility gate in `docs/data/live-feature-compatibility.md` passes.
